package test_core_compress

import "core:compress"
import "core:compress/zstd"
import "core:slice"
import "core:testing"

// A bit flip can leave a valid frame. Check bounds and progress independently
// of whether the decoder accepted it. Keep both input and output bounded.
@(test)
zstd_fuzz_frames :: proc(t: ^testing.T) {
	seed := u32(0x8878)
	data: [4096]u8
	for &b in data {
		seed = seed * 1664525 + 1013904223
		b = u8(seed >> 27) + 192
	}
	packed: [dynamic]u8
	defer delete(packed)
	testing.expect_value(t, zstd.compress(&packed, data[:]), nil)
	guard: [4098]u8
	guard[0], guard[4097] = 43, 61
	dst := guard[1:4097]
	opts := compress.Options{max_memory = 4 << 20, max_output_size = len(dst)}
	cases := [?]struct{frame, dictionary: []u8}{
		{packed[:], nil},
		{#load("zstd_vector_raw.zst"), ZSTD_RAW},
		{#load("zstd_vector_trained.zst"), ZSTD_TRAINED},
		{#load("zstd_vector_no_id.zst"), ZSTD_TRAINED},
	}
	for c in cases {
		frame := slice.clone(c.frame)
		defer delete(frame)
		dict := slice.clone(c.dictionary)
		defer delete(dict)
		for cut in 0..<len(frame) {
			_, err := zstd.decompress(dst, frame[:cut], opts, dict)
			testing.expect(t, err != nil)
		}
		for i in 0..<(512 if SLIM_TESTS else 4096) {
			target := frame
			if len(dict) != 0 && i % 2 == 1 {
				target = dict[:min(len(dict), 128)]
			}
			seed = seed * 1664525 + 1013904223
			index := int((seed >> 8) % u32(len(target)))
			mask := u8(1) << (seed & 7)
			target[index] ~= mask
			src := frame
			if i % 3 == 0 {
				src = frame[:int((seed >> 3) % u32(len(frame)))]
			}
			n, _ := zstd.decompress(dst, src, opts, dict)
			testing.expect(t, n >= 0 && n <= len(dst))
			testing.expect(t, guard[0] == 43 && guard[4097] == 61)
			if i % 16 == 0 {
				output: [dynamic]byte
				defer delete(output)
				ctx := compress.init_context(&src, &output)
				zstd_unpack(.Reader, &ctx, &output, -1, opts, dict)
				testing.expect(t, len(output) <= len(dst))
			}
			target[index] ~= mask
		}
	}
}
