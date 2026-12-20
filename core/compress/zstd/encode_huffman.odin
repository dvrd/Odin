package compress_zstd

@(private)
ZSTD_Huffman_Encoder :: struct {
	width: [256]u8,
	code:  [256]u16,
}

// Binary package-merge. Each list merges the leaves with consecutive pairs
// from the preceding list. Selected pairs always form a prefix, so only
// their number is needed when walking back down to the leaves.
@(private)
zstd_huffman_lengths :: proc(lengths: ^[256]u8, hist: ^[256]int) -> (last: int) {
	leaves: [256]u16
	count := 0
	for freq, symbol in hist {
		if freq == 0 {
			continue
		}
		last = symbol
		i := count
		for i > 0 && hist[leaves[i - 1]] > freq {
			leaves[i] = leaves[i - 1]
			i -= 1
		}
		leaves[i] = u16(symbol)
		count += 1
	}
	if count < 2 {
		return 0
	}
	PAIR :: 256
	lists: [ZSTD_MAX_DEPTH][512]u16 = ---
	costs: [2][512]int = ---
	n := 0
	for level in 0..<ZSTD_MAX_DEPTH {
		prev := &costs[1 - level % 2]
		curr := &costs[level % 2]
		a, b, pos := 0, 0, 0
		for a < count || b + 1 < n {
			if b + 1 < n && (a == count || prev[b] + prev[b + 1] < hist[leaves[a]]) {
				lists[level][pos] = PAIR
				curr[pos] = prev[b] + prev[b + 1]
				b += 2
			} else {
				lists[level][pos] = leaves[a]
				curr[pos] = hist[leaves[a]]
				a += 1
			}
			pos += 1
		}
		n = pos
	}
	selected := 2 * count - 2
	for level := ZSTD_MAX_DEPTH - 1; level >= 0; level -= 1 {
		pairs := 0
		for item in lists[level][:selected] {
			if item == PAIR {
				pairs += 1
			} else {
				lengths[item] += 1
			}
		}
		selected = 2 * pairs
	}
	return
}

// Zstandard orders codes from longest to shortest, breaking ties by
// symbol. The last nonzero weight is implicit in the tree description.
@(private)
zstd_huffman_codes :: proc(t: ^ZSTD_Huffman_Encoder, weights: ^[256]u8) {
	depth: u8
	rank: [ZSTD_MAX_DEPTH + 1]u32
	for width in t.width {
		depth = max(depth, width)
		rank[width] += 1
	}
	pos := u32(0)
	for width := depth; width > 0; width -= 1 {
		n := rank[width]
		rank[width] = pos
		pos += n << (depth - width)
	}
	assert(pos == 1 << depth)
	for width, symbol in t.width {
		if width != 0 {
			weights[symbol] = depth + 1 - width
			t.code[symbol] = u16(rank[width] >> (depth - width))
			rank[width] += 1 << (depth - width)
		}
	}
}

// FSE-coded weights use two interleaved states. Start each with its
// final symbol, then unwind the other transitions in reverse order.
@(private)
zstd_compress_weights :: proc(dst, weights: []u8) -> int {
	hist: [ZSTD_MAX_DEPTH + 1]int
	for w in weights {
		hist[w] += 1
	}
	if hist[weights[0]] == len(weights) {
		return 0
	}
	t: ZSTD_FSE_Encoder
	n := zstd_make_fse(&t, dst, hist[:], len(weights), 6)
	if n == 0 {
		return 0
	}
	w := ZSTD_Bit_Writer{dst = dst[n:]}
	states: [2]u32
	for i := len(weights) - 1; i >= 0; i -= 1 {
		if i >= len(weights) - 2 {
			states[i & 1] = zstd_fse_start(&t, weights[i])
		} else {
			states[i & 1] = zstd_fse_encode(&w, &t, weights[i], states[i & 1])
			zstd_flush_word(&w)
		}
	}
	zstd_put_bits(&w, states[1], t.log)
	zstd_put_bits(&w, states[0], t.log)
	size := zstd_finish_bits(&w)
	return n + size if size != 0 else 0
}

@(private)
zstd_write_weights :: proc(dst, weights: []u8) -> int {
	n := zstd_compress_weights(dst[1:], weights)
	if n > 0 && (len(weights) > 128 || n < (len(weights) + 1) / 2) {
		dst[0] = u8(n)
		return 1 + n
	}
	if len(weights) > 128 {
		return 0
	}
	dst[0] = u8(127 + len(weights))
	for w, i in weights {
		if i & 1 == 0 {
			dst[1 + i / 2] = w << 4
		} else {
			dst[1 + i / 2] |= w
		}
	}
	return 1 + (len(weights) + 1) / 2
}

@(private)
zstd_encode_literals :: proc(t: ^ZSTD_Huffman_Encoder, dst, src: []u8) -> int #no_bounds_check {
	w := ZSTD_Bit_Writer{dst = dst}
	i := len(src)
	// Five symbols of at most eleven bits fit beside the partial byte.
	for i >= 5 {
		#unroll for j in 1..=5 {
			b := src[i - j]
			w.word |= u64(t.code[b]) << (w.count & 63)
			w.count += t.width[b]
		}
		zstd_flush_word(&w)
		i -= 5
	}
	for i > 0 {
		i -= 1
		b := src[i]
		zstd_put_bits(&w, u32(t.code[b]), t.width[b])
	}
	return zstd_finish_bits(&w)
}

// Each stream ends in a one bit and rounds up separately to a byte.
@(private)
zstd_literal_cost :: proc(t: ^ZSTD_Huffman_Encoder, counts: ^[4][256]u32, streams: int) -> int {
	size := 0
	for stream in counts[:streams] {
		bits := 1
		for n, b in stream {
			if n != 0 && t.width[b] == 0 {
				return max(int)
			}
			bits += int(n) * int(t.width[b])
		}
		size += (bits + 7) / 8
	}
	return size
}

@(private)
zstd_huffman_section :: proc(s: ^ZSTD, dst, literals: []u8, raw_size: int, tree: ^ZSTD_Huffman_Encoder) -> int {
	length := len(literals)
	if length < 8 {
		return 0
	}
	// For large literal sections sample 4 KiB across the block. A
	// uniform byte distribution has 16 occurrences per symbol and
	// about 4096 total squared deviation. Avoid building a tree for
	// data close to that distribution, such as compressed input.
	if length >= 32768 {
		sample: [256]int
		for i in 0..<64 {
			start := i * length / 64
			for b in literals[start:][:64] {
				sample[b] += 1
			}
		}
		deviation := 0
		for n in sample {
			deviation += (n - 16) * (n - 16)
		}
		if deviation < 5120 {
			return 0
		}
	}
	// Count the four independent streams together and reuse their
	// histograms to price both trees without rereading the literals.
	streams := 1 if length < 1024 else 4
	part := (length + streams - 1) / streams
	counts: [4][256]u32
	if streams == 4 {
		tail := length - 3 * part
		for i in 0..<tail {
			#unroll for j in 0..<4 {
				counts[j][literals[j * part + i]] += 1
			}
		}
		for i in tail..<part {
			for j in 0..<3 {
				counts[j][literals[j * part + i]] += 1
			}
		}
	} else {
		for b in literals {
			counts[0][b] += 1
		}
	}
	hist: [256]int = ---
	for &n, b in hist {
		n = int(counts[0][b] + counts[1][b] + counts[2][b] + counts[3][b])
	}
	// If every pair costs at least as much as the heaviest leaf, an
	// optimal tree has eight bits per byte and can't beat raw literals.
	low, high := length, 0
	for n in hist {
		low, high = min(low, n), max(high, n)
	}
	if low * 2 >= high {
		return 0
	}
	last := zstd_huffman_lengths(&tree.width, &hist)
	if last == 0 {
		return 0
	}
	weights: [256]u8
	zstd_huffman_codes(tree, &weights)
	description: [128]u8
	n := zstd_write_weights(description[:], weights[:last])
	width := 3 if length < 1024 else (4 if length < 16384 else 5)
	jump := 0 if streams == 1 else 6
	cost := zstd_literal_cost(tree, &counts, streams) + n if n > 0 else max(int)
	old := zstd_literal_cost(&s.huffman, &counts, streams)
	t := tree
	kind := 2
	if old <= cost {
		t, kind, cost, n = &s.huffman, 3, old, 0
	}
	if cost >= raw_size - width - jump || cost > len(dst) - width - jump {
		return 0
	}
	format := 0 if streams == 1 else width - 2
	header := u64(kind | (format << 2)) | (u64(length) << 4) | (u64(cost + jump) << uint(4 * width + 2))
	zstd_store(dst, header, width)
	copy(dst[width:], description[:n])
	pos := width + n + jump
	for i in 0..<streams {
		src := literals[i * part:min(length, (i + 1) * part)]
		size := zstd_encode_literals(t, dst[pos:], src)
		assert(size > 0)
		if i + 1 < streams {
			zstd_store(dst[width + n + 2 * i:], u64(size), 2)
		}
		pos += size
	}
	return pos
}
