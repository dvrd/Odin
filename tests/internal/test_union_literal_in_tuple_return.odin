package test_internal

import "core:testing"

// A constant struct whose union field holds a variant is built with an anonymous LLVM type of the
// same layout. Packing it into a multi-value return inserted it into the tuple's own struct type
// unchanged; the builder folded that into an invalid constant, so the caller read nil or crashed.

@(private="file") Tuple_Err_A :: enum { None, Invalid }
@(private="file") Tuple_Err_B :: enum u32 { No_Error = 0, Protocol_Error = 1, Frame_Size_Error = 6 }
@(private="file") Tuple_Err   :: union #shared_nil { Tuple_Err_A, Tuple_Err_B }
@(private="file") Tuple_R     :: struct { error: Tuple_Err, consumed: int }
@(private="file") Tuple_Outer :: struct { inner: Tuple_R, tag: u8 }

@(private="file") two_results   :: proc() -> (int, Tuple_R) { return {}, { error = .Frame_Size_Error } }
@(private="file") three_results :: proc() -> (Tuple_R, int, Tuple_R) {
	return { error = .Protocol_Error, consumed = 3 }, 7, { error = .Invalid }
}
@(private="file") nested_result :: proc() -> (bool, Tuple_Outer) {
	return true, { inner = { error = .Frame_Size_Error, consumed = 9 }, tag = 2 }
}
@(private="file") named_results :: proc() -> (n: int, r: Tuple_R) {
	return 1, { error = .Frame_Size_Error }
}
// Large enough to be returned through a pointer on every target.
@(private="file") large_results :: proc() -> ([64]int, Tuple_R) {
	return {}, { error = .Frame_Size_Error, consumed = 5 }
}

@(test)
union_literal_in_tuple_return :: proc(t: ^testing.T) {
	{
		_, r := two_results()
		testing.expect_value(t, r.error, Tuple_Err(Tuple_Err_B.Frame_Size_Error))
	}
	{
		a, n, b := three_results()
		testing.expect_value(t, a.error, Tuple_Err(Tuple_Err_B.Protocol_Error))
		testing.expect_value(t, a.consumed, 3)
		testing.expect_value(t, n, 7)
		testing.expect_value(t, b.error, Tuple_Err(Tuple_Err_A.Invalid))
	}
	{
		ok, o := nested_result()
		testing.expect(t, ok)
		testing.expect_value(t, o.inner.error, Tuple_Err(Tuple_Err_B.Frame_Size_Error))
		testing.expect_value(t, o.inner.consumed, 9)
		testing.expect_value(t, o.tag, 2)
	}
	{
		n, r := named_results()
		testing.expect_value(t, n, 1)
		testing.expect_value(t, r.error, Tuple_Err(Tuple_Err_B.Frame_Size_Error))
	}
	{
		_, r := large_results()
		testing.expect_value(t, r.error, Tuple_Err(Tuple_Err_B.Frame_Size_Error))
		testing.expect_value(t, r.consumed, 5)
	}
}
