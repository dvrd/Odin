package compress_zstd

@(private)
ZSTD_DICTIONARY_MAGIC :: 0xEC30A437

// Only the tables and offsets are copied. The dictionary content is borrowed.
@(private)
ZSTD_Dictionary :: struct {
	id:         u32,
	content:    []u8,
	offsets:    [3]u64,
	huffman:    ZSTD_Huffman_Table,
	ll, of, ml: ZSTD_FSE_Table,
}

@(private)
zstd_parse_dictionary :: proc(d: ^ZSTD_Dictionary, data: []u8) -> (err: Error) {
	d.id      = 0
	d.content = data
	d.offsets = {1, 4, 8}
	if len(data) < 4 {
		return nil
	}
	input := data
	magic := zstd_read_le(&input, 4) or_return
	if magic != ZSTD_DICTIONARY_MAGIC {
		return nil
	}
	if zstd_dictionary_header(d, input) != nil {
		return ZSTD_Error.Invalid_Dictionary
	}
	return nil
}

@(private)
zstd_dictionary_header :: proc(d: ^ZSTD_Dictionary, data: []u8) -> (err: Error) {
	input := data
	d.id = u32(zstd_read_le(&input, 4) or_return)
	if d.id == 0 {
		return ZSTD_Error.Invalid_Dictionary
	}
	zstd_read_tree(&d.huffman, &input) or_return
	// The order differs from the sequence section of a compressed block.
	zstd_read_distribution(&d.of, &input, 32, 8) or_return
	zstd_read_distribution(&d.ml, &input, 53, 9) or_return
	zstd_read_distribution(&d.ll, &input, 36, 9) or_return
	for &offset in d.offsets {
		offset = zstd_read_le(&input, 4) or_return
	}
	for offset in d.offsets {
		if offset == 0 || offset > u64(len(input)) {
			return ZSTD_Error.Invalid_Dictionary
		}
	}
	d.content = input
	return nil
}
