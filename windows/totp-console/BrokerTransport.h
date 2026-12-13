#pragma once

#include <winsock2.h>
#include <ws2tcpip.h>
#include <openssl/ssl.h>
#include <openssl/evp.h>
#include <openssl/crypto.h>
#include <openssl/pem.h>

#include "Pkinit.h"

#include <memory>
#include <cstdio>
#include <cstdint>

namespace private_ad {

struct Winsock {
    Winsock() {
        WSADATA data{};
        int result = WSAStartup(MAKEWORD(2, 2), &data);
        if (result) throw NativeError("start pre-logon networking", result);
    }
    ~Winsock() { WSACleanup(); }
};

struct Socket {
    SOCKET handle = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    ~Socket() { if (handle != INVALID_SOCKET) closesocket(handle); }
};

inline std::string local_path(const char* suffix) {
    return std::string("C:\\ProgramData\\PrivateAD-TotpConsole\\") + suffix;
}

inline void connected(Socket& socket) {
    if (socket.handle == INVALID_SOCKET) throw NativeError("open broker socket", WSAGetLastError());
    sockaddr_in endpoint{};
    endpoint.sin_family = AF_INET;
    endpoint.sin_port = htons(19463);
    InetPtonW(AF_INET, L"172.30.190.30", &endpoint.sin_addr);
    u_long nonblocking = 1;
    if (ioctlsocket(socket.handle, FIONBIO, &nonblocking)) throw NativeError("configure broker socket", WSAGetLastError());
    if (connect(socket.handle, reinterpret_cast<const sockaddr*>(&endpoint), sizeof(endpoint)) == SOCKET_ERROR) {
        const int reason = WSAGetLastError();
        if (reason != WSAEWOULDBLOCK) throw NativeError("connect to broker", reason);
        fd_set writable, errors;
        FD_ZERO(&writable);
        FD_ZERO(&errors);
        FD_SET(socket.handle, &writable);
        FD_SET(socket.handle, &errors);
        timeval wait{4, 0};
        if (select(0, nullptr, &writable, &errors, &wait) != 1 || !FD_ISSET(socket.handle, &writable))
            throw NativeError("broker unavailable", WSAETIMEDOUT);
        int pending_error = 0;
        int size = sizeof(pending_error);
        if (getsockopt(socket.handle, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&pending_error), &size) || pending_error)
            throw NativeError("connect to broker", pending_error ? pending_error : WSAGetLastError());
    }
    DWORD timeout = 5000;
    nonblocking = 0;
    if (ioctlsocket(socket.handle, FIONBIO, &nonblocking) ||
        setsockopt(socket.handle, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout)) ||
        setsockopt(socket.handle, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout)))
        throw NativeError("configure broker deadline", WSAGetLastError());
}

inline void tls_read(SSL* connection, void* output, size_t length) {
    char* bytes = static_cast<char*>(output);
    while (length) {
        size_t count = 0;
        if (SSL_read_ex(connection, bytes, length, &count) != 1 || !count)
            throw NativeError("broker response was interrupted", ERROR_CONNECTION_ABORTED);
        bytes += count;
        length -= count;
    }
}

inline std::vector<BYTE> issue_for_codes(const char* first, const char* second) {
    OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, nullptr);
    Winsock networking;
    Socket socket;
    std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> context(SSL_CTX_new(TLS_client_method()), SSL_CTX_free);
    if (!context || SSL_CTX_set_min_proto_version(context.get(), TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(context.get(), TLS1_3_VERSION) != 1 ||
        SSL_CTX_set1_groups_list(context.get(), "X25519MLKEM768") != 1 ||
        SSL_CTX_set1_sigalgs_list(context.get(), "mldsa65") != 1 ||
        SSL_CTX_set_ciphersuites(context.get(), "TLS_AES_256_GCM_SHA384") != 1)
        throw NativeError("configure post-quantum TLS", ERROR_NOT_SUPPORTED);
    SSL_CTX_set_options(context.get(), SSL_OP_NO_TICKET);
    SSL_CTX_set_verify(context.get(), SSL_VERIFY_PEER, nullptr);
    if (SSL_CTX_load_verify_locations(context.get(), local_path("broker.pem").c_str(), nullptr) != 1 ||
        SSL_CTX_use_certificate_chain_file(context.get(), local_path("device-cert.pem").c_str()) != 1 ||
        SSL_CTX_use_PrivateKey_file(context.get(), local_path("device-key.pem").c_str(), SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(context.get()) != 1)
        throw NativeError("load enrolled transport identity", ERROR_INVALID_DATA);

    connected(socket);
    std::unique_ptr<SSL, decltype(&SSL_free)> connection(SSL_new(context.get()), SSL_free);
    if (!connection || SSL_set_fd(connection.get(), static_cast<int>(socket.handle)) != 1 ||
        SSL_connect(connection.get()) != 1 || SSL_get_verify_result(connection.get()) != X509_V_OK)
        throw NativeError("authenticate broker TLS", ERROR_ACCESS_DENIED);
    std::unique_ptr<X509, decltype(&X509_free)> remote(SSL_get1_peer_certificate(connection.get()), X509_free);
    std::unique_ptr<BIO, decltype(&BIO_free)> pem(BIO_new_file(local_path("broker.pem").c_str(), "r"), BIO_free);
    std::unique_ptr<X509, decltype(&X509_free)> expected(pem ? PEM_read_bio_X509(pem.get(), nullptr, nullptr, nullptr) : nullptr,
                                                      X509_free);
    const char* group = SSL_group_to_name(connection.get(), SSL_get_negotiated_group(connection.get()));
    if (!remote || !expected || X509_cmp(remote.get(), expected.get()) != 0 ||
        !group || _stricmp(group, "X25519MLKEM768") != 0)
        throw NativeError("verify pinned broker certificate and hybrid group", ERROR_ACCESS_DENIED);

    auto stamp = config_text(L"policy-stamp.txt");
    if (stamp.size() != 64 || stamp.find_first_not_of(L"0123456789abcdef") != std::wstring::npos)
        throw NativeError("invalid enrollment policy fingerprint", ERROR_INVALID_DATA);
    std::string policy(stamp.begin(), stamp.end());
    std::array<char, 256> request{};
    int length = std::snprintf(request.data() + 4, request.size() - 4,
        "{\"op\":\"windows-logon\",\"user\":\"totpconsole\",\"code_a\":\"%.8s\",\"code_b\":\"%.8s\",\"policy\":\"%s\"}",
        first, second, policy.c_str());
    if (length <= 0 || length >= static_cast<int>(request.size() - 4)) {
        SecureZeroMemory(request.data(), request.size());
        throw NativeError("invalid broker request length", ERROR_INVALID_DATA);
    }
    uint32_t frame = htonl(static_cast<uint32_t>(length));
    memcpy(request.data(), &frame, 4);
    size_t sent = 0;
    int wrote = SSL_write_ex(connection.get(), request.data(), length + 4, &sent);
    SecureZeroMemory(request.data(), request.size());
    if (wrote != 1 || sent != static_cast<size_t>(length + 4))
        throw NativeError("send authenticated broker request", ERROR_CONNECTION_ABORTED);

    tls_read(connection.get(), &frame, sizeof(frame));
    const uint32_t size = ntohl(frame);
    if (size == 0 || size > 8192) throw NativeError("invalid broker response length", ERROR_INVALID_DATA);
    std::string response(size, '\0');
    tls_read(connection.get(), response.data(), response.size());
    constexpr char prefix[] = "{\"ok\":true,\"certificate\":\"";
    const size_t start = sizeof(prefix) - 1;
    if (response.size() <= start + 2 || !response.starts_with(prefix) || !response.ends_with("\"}"))
        throw NativeError("two-code sign-in was denied", ERROR_LOGON_FAILURE);
    const DWORD base64_size = static_cast<DWORD>(response.size() - start - 2);
    DWORD bytes = 0;
    if (!CryptStringToBinaryA(response.c_str() + start, base64_size, CRYPT_STRING_BASE64 | CRYPT_STRING_STRICT,
                              nullptr, &bytes, nullptr, nullptr) || bytes == 0 || bytes > 4096)
        throw NativeError("invalid broker certificate encoding", ERROR_INVALID_DATA);
    std::vector<BYTE> der(bytes);
    if (!CryptStringToBinaryA(response.c_str() + start, base64_size, CRYPT_STRING_BASE64 | CRYPT_STRING_STRICT,
                              der.data(), &bytes, nullptr, nullptr) || bytes != der.size())
        throw NativeError("invalid broker certificate encoding", ERROR_INVALID_DATA);
    return der;
}

} // namespace private_ad
