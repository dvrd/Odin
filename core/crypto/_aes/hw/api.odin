package aes_hw

@(require) import "core:sys/info"

// is_supported returns true if and only if (⟺) hardware accelerated AES
// is supported.
is_supported :: proc "contextless" () -> bool {
	when ODIN_ARCH == .amd64 {
		// Note: Everything with AES-NI has support for
		// the required SSE extxtensions.
		req_features :: info.CPU_Features{
			.sse2,
			.ssse3,
			.sse41,
			.aes,
		}
		return info.cpu_features() >= req_features
	} else when ODIN_ARCH == .arm64 || ODIN_ARCH == .arm32 {
		req_features :: info.CPU_Features{
			.asimd,
			.aes,
		}
		return info.cpu_features() >= req_features
	} else {
		return false
	}
}

// is_ghash_supported returns true if and only if (⟺) hardware accelerated
// GHASH is supported.
is_ghash_supported :: proc "contextless" () -> bool {
	// Just having hardware GHASH is silly.
	if !is_supported() {
		return false
	}

	when ODIN_ARCH == .amd64 {
		return info.cpu_features() >= info.CPU_Features{
			.pclmulqdq,
		}
	} else when ODIN_ARCH == .arm64 {
		return info.cpu_features() >= info.CPU_Features{
			.pmull,
		}
	} else {
		return false
	}
}

// is_vaes_supported returns true if and only if (⟺) hardware accelerated
// AES on 256-bit vectors (VAES) is supported.
is_vaes_supported :: proc "contextless" () -> bool {
	when ODIN_ARCH == .amd64 {
		if !is_supported() {
			return false
		}
		return info.cpu_features() >= info.CPU_Features{
			.avx,
			.avx2,
			.vaes,
		}
	} else {
		return false
	}
}

// Ghash_Key is a GHASH key prepared once by ghash_init_key (the powers of
// the key, in the layout the hardware GHASH uses), so that ghash_with_key
// does no per-call key setup.  It holds key material: sanitize it when done.
Ghash_Key :: struct {
	// Stored as bytes rather than vectors for the same reason as Context.
	_powers: [_GHASH_KEY_ENTRIES][16]byte,
}

@(private)
_GHASH_KEY_ENTRIES :: 16 when ODIN_ARCH == .arm64 else 8 when ODIN_ARCH == .amd64 else 1

// Context is a keyed AES (ECB) instance.
Context :: struct {
	// Note: The ideal thing to do is for the expanded round keys to be
	// arrays of `u8x16`, however that implies alignment (or using AVX).
	//
	// All the people using e-waste processors that don't support an
	// instruction set that has been around for over 10 years are why
	// we can't have nice things.
	_sk_exp_enc: [15][16]byte,
	_sk_exp_dec: [15][16]byte,
	_num_rounds: int,
}

// init initializes a context for AES with the provided key.
init :: proc(ctx: ^Context, key: []byte) {
	keysched(ctx, key)
}
