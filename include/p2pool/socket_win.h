#ifndef P2POOL_SOCKET_WIN_H
#define P2POOL_SOCKET_WIN_H

#ifdef _WIN32
#  include <winsock2.h>
#  include <ws2tcpip.h>
#  define p2pool_close_socket(fd) closesocket(fd)
#  define P2POOL_SETSOCKOPT(fd, level, opt, val, len) setsockopt((fd), (level), (opt), (val), (int)(len))
#  define p2pool_ssize_t SSIZE_T
#  ifndef MSG_PEEK
#    define MSG_PEEK 0x2
#  endif
#else
#  include <sys/socket.h>
#  include <netinet/in.h>
#  include <arpa/inet.h>
#  include <netdb.h>
#  include <unistd.h>
#  define p2pool_close_socket(fd) close(fd)
#  define P2POOL_SETSOCKOPT(fd, level, opt, val, len) setsockopt((fd), (level), (opt), (val), (len))
#  define p2pool_ssize_t ssize_t
#endif

#endif
