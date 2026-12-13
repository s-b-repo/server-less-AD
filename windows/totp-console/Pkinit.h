#pragma once

#include <windows.h>
#include <wincrypt.h>
#include <ntsecapi.h>

#include <array>
#include <cwchar>
#include <stdexcept>
#include <string>
#include <vector>

namespace private_ad {

inline constexpr wchar_t work_dir[] = L"C:\\ProgramData\\PrivateAD-TotpConsole\\";
inline constexpr wchar_t provider_name[] = L"Microsoft Base Smart Card Crypto Provider";
inline constexpr wchar_t domain[] = L"ad.example.test";
inline constexpr wchar_t user[] = L"totpconsole";

struct NativeError : std::runtime_error {
    DWORD code;
    NativeError(const char* operation, DWORD error = GetLastError()) : std::runtime_error(operation), code(error) {}
};

inline std::vector<BYTE> read_local(const wchar_t* filename, DWORD limit) {
    std::wstring path = std::wstring(work_dir) + filename;
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                              FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) throw NativeError("read configuration");
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(file, &size) || size.QuadPart <= 0 || size.QuadPart > limit) {
        CloseHandle(file);
        throw NativeError("configuration length", ERROR_INVALID_DATA);
    }
    std::vector<BYTE> data(static_cast<size_t>(size.QuadPart));
    DWORD used = 0;
    BOOL read = ReadFile(file, data.data(), static_cast<DWORD>(data.size()), &used, nullptr);
    CloseHandle(file);
    if (!read || used != data.size()) throw NativeError("read configuration", ERROR_READ_FAULT);
    return data;
}

inline std::wstring config_text(const wchar_t* name) {
    auto bytes = read_local(name, 1024);
    std::wstring text;
    for (BYTE value : bytes) {
        if (value < 0x20 || value > 0x7e) throw NativeError("configuration characters", ERROR_INVALID_DATA);
        text.push_back(static_cast<wchar_t>(value));
    }
    return text;
}

struct CardPin {
    DATA_BLOB clear{};

    CardPin() {
        auto bytes = read_local(L"card-pin.bin", 4096);
        char entropy_text[] = "PrivateAD lab smart card PIN v1";
        DATA_BLOB encrypted{static_cast<DWORD>(bytes.size()), bytes.data()};
        DATA_BLOB entropy{sizeof(entropy_text) - 1, reinterpret_cast<BYTE*>(entropy_text)};
        if (!CryptUnprotectData(&encrypted, nullptr, &entropy, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &clear))
            throw NativeError("open protected card PIN");
        if (clear.cbData < 8 || clear.cbData > 127) {
            wipe();
            throw NativeError("invalid protected card PIN", ERROR_INVALID_DATA);
        }
    }

    CardPin(const CardPin&) = delete;
    CardPin& operator=(const CardPin&) = delete;
    ~CardPin() { wipe(); }

    void wipe() {
        if (clear.pbData) {
            SecureZeroMemory(clear.pbData, clear.cbData);
            LocalFree(clear.pbData);
            clear = {};
        }
    }
};

inline void install_card_certificate(const std::vector<BYTE>& der, const std::wstring& reader,
                                     const std::wstring& container, const CardPin& pin) {
    const std::wstring qualified = L"\\\\.\\" + reader + L"\\" + container;
    HCRYPTPROV context = 0;
    if (!CryptAcquireContextW(&context, qualified.c_str(), provider_name, PROV_RSA_FULL, CRYPT_SILENT))
        throw NativeError("open platform card container");
    HCRYPTKEY key = 0;
    PCCERT_CONTEXT certificate = nullptr;
    std::array<BYTE, 128> encoded_pin{};
    try {
        memcpy(encoded_pin.data(), pin.clear.pbData, pin.clear.cbData);
        if (!CryptSetProvParam(context, PP_KEYEXCHANGE_PIN, encoded_pin.data(), 0))
            throw NativeError("authorize platform card container");
        if (!CryptGetUserKey(context, AT_KEYEXCHANGE, &key)) throw NativeError("open platform card key");
        certificate = CertCreateCertificateContext(X509_ASN_ENCODING, der.data(), static_cast<DWORD>(der.size()));
        if (!certificate) throw NativeError("read issued certificate");
        if (CertVerifyTimeValidity(nullptr, certificate->pCertInfo) != 0)
            throw NativeError("expired or early certificate", ERROR_INVALID_TIME);
        DWORD public_size = 0;
        if (!CryptExportPublicKeyInfo(context, AT_KEYEXCHANGE, X509_ASN_ENCODING, nullptr, &public_size))
            throw NativeError("read platform public key");
        std::vector<BYTE> public_bytes(public_size);
        auto* public_key = reinterpret_cast<PCERT_PUBLIC_KEY_INFO>(public_bytes.data());
        if (!CryptExportPublicKeyInfo(context, AT_KEYEXCHANGE, X509_ASN_ENCODING, public_key, &public_size) ||
            !CertComparePublicKeyInfo(X509_ASN_ENCODING, public_key, &certificate->pCertInfo->SubjectPublicKeyInfo))
            throw NativeError("certificate for a different key", ERROR_INVALID_DATA);
        if (!CryptSetKeyParam(key, KP_CERTIFICATE, certificate->pbCertEncoded, 0))
            throw NativeError("install temporary certificate on the card");
    } catch (...) {
        SecureZeroMemory(encoded_pin.data(), encoded_pin.size());
        if (certificate) CertFreeCertificateContext(certificate);
        if (key) CryptDestroyKey(key);
        CryptReleaseContext(context, 0);
        throw;
    }
    SecureZeroMemory(encoded_pin.data(), encoded_pin.size());
    CertFreeCertificateContext(certificate);
    CryptDestroyKey(key);
    CryptReleaseContext(context, 0);
}

// The platform SDK documents the CSP layout but does not put it in a public header.
struct CspHeader {
    DWORD bytes;
    DWORD type;
    ULONGLONG reserved;
    DWORD flags;
    DWORD key_spec;
    DWORD card;
    DWORD reader;
    DWORD container;
    DWORD provider;
};
static_assert(sizeof(CspHeader) == 40);

inline void pack_kerberos(std::vector<BYTE>& message, const std::wstring& reader, const std::wstring& container,
                          const CardPin& card_pin, DWORD prefix = 2) {
    const std::wstring csp = provider_name;
    const DWORD csp_size = static_cast<DWORD>(sizeof(CspHeader) +
        (prefix + 1 + reader.size() + 1 + container.size() + 1 + csp.size() + 1) * sizeof(wchar_t));
    const size_t strings = sizeof(domain) + sizeof(user) + (card_pin.clear.cbData + 1) * sizeof(wchar_t);
    message.assign(sizeof(KERB_CERTIFICATE_LOGON) + strings + csp_size, 0);
    auto* logon = reinterpret_cast<KERB_CERTIFICATE_LOGON*>(message.data());
    logon->MessageType = KerbCertificateLogon;
    size_t offset = sizeof(*logon);
    auto pack_string = [&](UNICODE_STRING& field, const wchar_t* input, size_t chars) {
        field.Length = static_cast<USHORT>(chars * sizeof(wchar_t));
        field.MaximumLength = field.Length + sizeof(wchar_t);
        field.Buffer = reinterpret_cast<wchar_t*>(offset);
        memcpy(message.data() + offset, input, field.Length);
        offset += field.MaximumLength;
    };
    pack_string(logon->DomainName, domain, std::size(domain) - 1);
    pack_string(logon->UserName, user, std::size(user) - 1);
    std::array<wchar_t, 128> wide_pin{};
    for (DWORD i = 0; i < card_pin.clear.cbData; ++i) wide_pin[i] = card_pin.clear.pbData[i];
    pack_string(logon->Pin, wide_pin.data(), card_pin.clear.cbData);
    SecureZeroMemory(wide_pin.data(), sizeof(wide_pin));
    logon->CspDataLength = csp_size;
    logon->CspData = reinterpret_cast<BYTE*>(offset);
    CspHeader header{csp_size, 1, 0, 0, AT_KEYEXCHANGE, prefix, prefix + 1,
                     static_cast<DWORD>(prefix + 1 + reader.size() + 1), 0};
    header.provider = static_cast<DWORD>(header.container + container.size() + 1);
    memcpy(message.data() + offset, &header, sizeof(header));
    BYTE* names = message.data() + offset + sizeof(header);
    memcpy(names + header.reader * sizeof(wchar_t), reader.c_str(), (reader.size() + 1) * sizeof(wchar_t));
    memcpy(names + header.container * sizeof(wchar_t), container.c_str(), (container.size() + 1) * sizeof(wchar_t));
    memcpy(names + header.provider * sizeof(wchar_t), csp.c_str(), (csp.size() + 1) * sizeof(wchar_t));
}

inline ULONG kerberos_package(HANDLE connection) {
    char text[] = "Kerberos";
    LSA_STRING name{sizeof(text) - 1, sizeof(text), text};
    ULONG package_id = 0;
    NTSTATUS status = LsaLookupAuthenticationPackage(connection, &name, &package_id);
    if (status) throw NativeError("look up Kerberos", LsaNtStatusToWinError(status));
    return package_id;
}

} // namespace private_ad
