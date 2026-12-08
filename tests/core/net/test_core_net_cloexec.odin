#+build darwin, linux, freebsd, netbsd, openbsd
package test_core_net

import "core:net"
import "core:sys/posix"
import "core:testing"
import "core:time"

@(private="file")
expect_close_on_exec :: proc(t: ^testing.T, socket: net.Any_Socket, what: string, loc := #caller_location) {
	flags := posix.fcntl(posix.FD(net.any_socket_to_socket(socket)), .GETFD, 0)
	testing.expectf(t, flags != -1 && flags & i32(posix.FD_CLOEXEC) != 0, "%v is not close-on-exec (flags %v)", what, flags, loc = loc)
}

// Every socket core:net hands back must be close-on-exec from the moment it exists,
// or a process started by another thread can inherit it.
@(test)
sockets_are_close_on_exec :: proc(t: ^testing.T) {
	tcp, terr := net.create_socket(.IP4, .TCP)
	testing.expect_value(t, terr, nil)
	expect_close_on_exec(t, tcp, "create_socket(.TCP)")
	net.close(tcp)

	udp, uerr := net.create_socket(.IP4, .UDP)
	testing.expect_value(t, uerr, nil)
	expect_close_on_exec(t, udp, "create_socket(.UDP)")
	net.close(udp)

	listener, lerr := net.listen_tcp({net.IP4_Loopback, 0})
	testing.expect_value(t, lerr, nil)
	if lerr != nil do return
	defer net.close(listener)
	expect_close_on_exec(t, listener, "listen_tcp")
	ep, _ := net.bound_endpoint(listener)

	for non_blocking in ([]bool{false, true}) {
		testing.expect_value(t, net.set_blocking(listener, !non_blocking), nil)

		client, derr := net.dial_tcp(ep)
		testing.expect_value(t, derr, nil)
		if derr != nil do return
		expect_close_on_exec(t, client, "dial_tcp")

		// A non-blocking accept can run before the loopback connection is queued.
		accepted: net.TCP_Socket
		aerr: net.Accept_Error
		for _ in 0 ..< 1000 {
			accepted, _, aerr = net.accept_tcp(listener)
			if aerr != .Would_Block do break
			time.sleep(time.Millisecond)
		}
		testing.expect_value(t, aerr, nil)
		if aerr == nil {
			expect_close_on_exec(t, accepted, "accept_tcp, non-blocking listener" if non_blocking else "accept_tcp, blocking listener")
			net.close(accepted)
		}
		net.close(client)
	}
}
