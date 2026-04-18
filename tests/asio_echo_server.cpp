// Minimal Asio sanity check for p2pool-cc (Stage 1): in-process TCP echo on ephemeral port.
#include <asio.hpp>
#include <asio/read_until.hpp>
#include <asio/write.hpp>

#include <cstdlib>
#include <cstring>
#include <functional>
#include <iostream>
#include <memory>
#include <string>

namespace {

void fail(const char* msg, const asio::error_code& ec)
{
	std::cerr << msg << ": " << ec.message() << '\n';
	std::exit(1);
}

// Single-threaded self-test: accept one connection, echo one line, verify.
int run_self_test()
{
	asio::io_context ioc;
	asio::ip::tcp::acceptor acceptor(ioc, asio::ip::tcp::endpoint(asio::ip::tcp::v4(), 0));
	const unsigned short port = acceptor.local_endpoint().port();

	asio::ip::tcp::socket server_sock(ioc);
	std::string server_line;
	asio::streambuf client_readbuf;

	acceptor.async_accept(server_sock, [&](const asio::error_code& ec) {
		if (ec)
			fail("async_accept", ec);
		asio::async_read_until(server_sock, asio::dynamic_buffer(server_line), '\n',
			[&](const asio::error_code& ec2, std::size_t n) {
				if (ec2)
					fail("server read_until", ec2);
				(void)n;
				asio::async_write(server_sock, asio::buffer(server_line),
					[&](const asio::error_code& ec3, std::size_t) {
						if (ec3)
							fail("server write", ec3);
					});
			});
	});

	asio::ip::tcp::socket client_sock(ioc);
	client_sock.async_connect(
		asio::ip::tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), port),
		[&](const asio::error_code& ec) {
			if (ec)
				fail("async_connect", ec);
			const std::string payload = "p2pool-asio-stage1\n";
			asio::async_write(client_sock, asio::buffer(payload),
				[&](const asio::error_code& ec2, std::size_t) {
					if (ec2)
						fail("client write", ec2);
					asio::async_read_until(client_sock, client_readbuf, '\n',
						[&](const asio::error_code& ec3, std::size_t) {
							if (ec3)
								fail("client read_until", ec3);
							std::istream is(&client_readbuf);
							std::string got;
							std::getline(is, got);
							if (got != "p2pool-asio-stage1") {
								std::cerr << "echo mismatch\n";
								std::exit(1);
							}
						});
				});
		});

	ioc.run();
	return 0;
}

} // namespace

int main(int argc, char** argv)
{
	if (argc >= 2 && std::strcmp(argv[1], "--self-test") == 0)
		return run_self_test();

	// Manual mode: echo lines on 0.0.0.0:port (default 19399).
	unsigned short port = 19399;
	if (argc >= 2)
		port = static_cast<unsigned short>(std::strtoul(argv[1], nullptr, 10));

	asio::io_context ioc{1};
	asio::ip::tcp::acceptor acceptor(ioc, asio::ip::tcp::endpoint(asio::ip::tcp::v4(), port));
	std::cerr << "asio_echo_server listening on " << port << " (send lines ending in \\n)\n";

	std::function<void()> do_accept;
	do_accept = [&]() {
		auto sock = std::make_shared<asio::ip::tcp::socket>(ioc);
		acceptor.async_accept(*sock, [sock, &do_accept](const asio::error_code& ec) {
			if (ec) {
				std::cerr << "accept: " << ec.message() << '\n';
				return;
			}
			auto buf = std::make_shared<std::string>();
			buf->reserve(4096);
			asio::async_read_until(*sock, asio::dynamic_buffer(*buf), '\n',
				[sock, buf](const asio::error_code& ec2, std::size_t) {
					if (ec2)
						return;
					asio::async_write(*sock, asio::buffer(*buf),
						[sock, buf](const asio::error_code&, std::size_t) {
							(void)buf;
						});
				});
			do_accept();
		});
	};
	do_accept();
	ioc.run();
	return 0;
}
