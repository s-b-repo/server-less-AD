#include "BrokerTransport.h"

#include <credentialprovider.h>
#include <objbase.h>

#include <atomic>
#include <new>

namespace {

using namespace private_ad;

const GUID provider_id = {0x9c51239e, 0x9275, 0x4e60, {0x90, 0x94, 0x0e, 0xfb, 0x2d, 0xe9, 0xa2, 0x14}};
const GUID logo_type = {0x2d837775, 0xf6cd, 0x464e, {0xa7, 0x45, 0x48, 0x2f, 0xd0, 0xb4, 0x74, 0x93}};
const GUID label_type = {0x286bbff3, 0xbad4, 0x438f, {0xb0, 0x07, 0x79, 0xb7, 0x26, 0x7c, 0x3d, 0x48}};
std::atomic_ulong instances{};
std::atomic_ulong locks{};

enum Field : DWORD { Logo, Title, Account, CodeA, CodeB, Submit, FieldCount };

constexpr struct {
    CREDENTIAL_PROVIDER_FIELD_TYPE type;
    const wchar_t* label;
} fields[] = {
    {CPFT_TILE_IMAGE, L"Private AD"},
    {CPFT_SMALL_TEXT, L"Private AD two-code sign-in"},
    {CPFT_SMALL_TEXT, L"PRIVATEAD\\totpconsole"},
    {CPFT_PASSWORD_TEXT, L"8-digit code A"},
    {CPFT_PASSWORD_TEXT, L"8-digit code B"},
    {CPFT_SUBMIT_BUTTON, L"Sign in"},
};

HRESULT copy_text(const wchar_t* text, PWSTR* out) {
    if (!out) return E_POINTER;
    size_t bytes = (wcslen(text) + 1) * sizeof(wchar_t);
    *out = static_cast<PWSTR>(CoTaskMemAlloc(bytes));
    if (!*out) return E_OUTOFMEMORY;
    memcpy(*out, text, bytes);
    return S_OK;
}

void log_status(const char* step, DWORD status) {
    const std::wstring path = std::wstring(work_dir) + L"provider-status.txt";
    HANDLE file = CreateFileW(path.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                              OPEN_ALWAYS, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) return;
    SYSTEMTIME now{};
    GetSystemTime(&now);
    char line[256]{};
    int bytes = std::snprintf(line, sizeof(line), "%04u-%02u-%02uT%02u:%02u:%02uZ %s 0x%08lx\r\n",
        now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute, now.wSecond, step, status);
    if (bytes > 0 && bytes < static_cast<int>(sizeof(line))) {
        DWORD written = 0;
        WriteFile(file, line, static_cast<DWORD>(bytes), &written, nullptr);
    }
    CloseHandle(file);
}

class Credential final : public ICredentialProviderCredential2 {
    std::atomic_ulong references{1};
    ICredentialProviderCredentialEvents* events = nullptr;
    std::array<wchar_t, 9> first{}, second{};

    void clear_codes(bool update_screen) {
        SecureZeroMemory(first.data(), sizeof(first));
        SecureZeroMemory(second.data(), sizeof(second));
        if (update_screen && events) {
            events->SetFieldString(this, CodeA, L"");
            events->SetFieldString(this, CodeB, L"");
        }
    }

    bool valid(const std::array<wchar_t, 9>& field) const {
        for (size_t position = 0; position < 8; ++position)
            if (field[position] < L'0' || field[position] > L'9') return false;
        return field[8] == 0;
    }

public:
    Credential() { ++instances; }
    ~Credential() {
        clear_codes(false);
        UnAdvise();
        --instances;
    }

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void** object) override {
        if (!object) return E_POINTER;
        *object = nullptr;
        if (iid == IID_IUnknown || iid == __uuidof(ICredentialProviderCredential) ||
            iid == __uuidof(ICredentialProviderCredential2)) {
            *object = static_cast<ICredentialProviderCredential2*>(this);
            AddRef();
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    ULONG STDMETHODCALLTYPE AddRef() override { return ++references; }
    ULONG STDMETHODCALLTYPE Release() override {
        ULONG remaining = --references;
        if (!remaining) delete this;
        return remaining;
    }

    HRESULT STDMETHODCALLTYPE Advise(ICredentialProviderCredentialEvents* value) override {
        if (value) value->AddRef();
        UnAdvise();
        events = value;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE UnAdvise() override {
        if (events) events->Release();
        events = nullptr;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE SetSelected(BOOL* auto_logon) override { *auto_logon = FALSE; return S_OK; }
    HRESULT STDMETHODCALLTYPE SetDeselected() override { clear_codes(true); return S_OK; }

    HRESULT STDMETHODCALLTYPE GetFieldState(DWORD field, CREDENTIAL_PROVIDER_FIELD_STATE* state,
                                            CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE* input) override {
        if (field >= FieldCount) return E_INVALIDARG;
        *state = field == Logo || field == Title ? CPFS_DISPLAY_IN_BOTH : CPFS_DISPLAY_IN_SELECTED_TILE;
        *input = field == CodeA ? CPFIS_FOCUSED : CPFIS_NONE;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE GetStringValue(DWORD field, LPWSTR* value) override {
        if (field >= FieldCount) return E_INVALIDARG;
        if (field == CodeA || field == CodeB) return copy_text(L"", value);
        return copy_text(fields[field].label, value);
    }

    HRESULT STDMETHODCALLTYPE SetStringValue(DWORD field, LPCWSTR value) override {
        if ((field != CodeA && field != CodeB) || !value) return E_INVALIDARG;
        auto& destination = field == CodeA ? first : second;
        SecureZeroMemory(destination.data(), sizeof(destination));
        size_t length = wcsnlen(value, destination.size());
        if (length >= destination.size()) return S_OK;
        memcpy(destination.data(), value, length * sizeof(wchar_t));
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE GetSubmitButtonValue(DWORD field, DWORD* adjacent) override {
        if (field != Submit) return E_INVALIDARG;
        *adjacent = CodeB;
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE GetBitmapValue(DWORD field, HBITMAP* bitmap) override {
        if (field != Logo || !bitmap) return E_INVALIDARG;
        *bitmap = nullptr;
        BITMAPINFO info{};
        info.bmiHeader.biSize = sizeof(info.bmiHeader);
        info.bmiHeader.biWidth = 48;
        info.bmiHeader.biHeight = -48;
        info.bmiHeader.biPlanes = 1;
        info.bmiHeader.biBitCount = 32;
        void* pixels = nullptr;
        HBITMAP image = CreateDIBSection(nullptr, &info, DIB_RGB_COLORS, &pixels, nullptr, 0);
        if (!image) return HRESULT_FROM_WIN32(GetLastError());
        HDC canvas = CreateCompatibleDC(nullptr);
        if (!canvas) { DeleteObject(image); return E_FAIL; }
        HGDIOBJ previous = SelectObject(canvas, image);
        const HICON icon = LoadIconW(nullptr, MAKEINTRESOURCEW(32518)); // IDI_SHIELD
        BOOL drew = DrawIconEx(canvas, 8, 8, icon, 32, 32, 0, nullptr, DI_NORMAL);
        SelectObject(canvas, previous);
        DeleteDC(canvas);
        if (!drew) { DeleteObject(image); return E_FAIL; }
        *bitmap = image;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE GetCheckboxValue(DWORD, BOOL*, LPWSTR*) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE SetCheckboxValue(DWORD, BOOL) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE GetComboBoxValueCount(DWORD, DWORD*, DWORD*) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE GetComboBoxValueAt(DWORD, DWORD, LPWSTR*) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE SetComboBoxSelectedValue(DWORD, DWORD) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE CommandLinkClicked(DWORD) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE GetUserSid(LPWSTR* sid) override { *sid = nullptr; return S_FALSE; }

    HRESULT STDMETHODCALLTYPE GetSerialization(CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE* response,
                        CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* serialized, LPWSTR* status,
                        CREDENTIAL_PROVIDER_STATUS_ICON* icon) override {
        *response = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
        *serialized = {};
        *status = nullptr;
        *icon = CPSI_NONE;
        if (!valid(first) || !valid(second)) {
            clear_codes(true);
            *icon = CPSI_ERROR;
            return copy_text(L"Enter two fresh eight-digit codes.", status);
        }
        std::array<char, 9> code_a{}, code_b{};
        for (size_t index = 0; index < 8; ++index) {
            code_a[index] = static_cast<char>(first[index]);
            code_b[index] = static_cast<char>(second[index]);
        }
        clear_codes(true);
        std::vector<BYTE> credentials;
        try {
            auto certificate = issue_for_codes(code_a.data(), code_b.data());
            SecureZeroMemory(code_a.data(), code_a.size());
            SecureZeroMemory(code_b.data(), code_b.size());
            const auto reader = config_text(L"reader.txt");
            const auto container = config_text(L"container.txt");
            CardPin card_pin;
            install_card_certificate(certificate, reader, container, card_pin);
            HANDLE lsa = nullptr;
            NTSTATUS connection = LsaConnectUntrusted(&lsa);
            if (connection) throw NativeError("connect to Kerberos", LsaNtStatusToWinError(connection));
            ULONG package = 0;
            try { package = kerberos_package(lsa); }
            catch (...) { LsaDeregisterLogonProcess(lsa); throw; }
            LsaDeregisterLogonProcess(lsa);
            pack_kerberos(credentials, reader, container, card_pin);
            auto* output = static_cast<BYTE*>(CoTaskMemAlloc(credentials.size()));
            if (!output) throw NativeError("allocate credentials", ERROR_OUTOFMEMORY);
            memcpy(output, credentials.data(), credentials.size());
            SecureZeroMemory(credentials.data(), credentials.size());
            serialized->clsidCredentialProvider = provider_id;
            serialized->ulAuthenticationPackage = package;
            serialized->cbSerialization = static_cast<ULONG>(credentials.size());
            serialized->rgbSerialization = output;
            *response = CPGSR_RETURN_CREDENTIAL_FINISHED;
            log_status("submitted certificate to Kerberos", ERROR_SUCCESS);
            return S_OK;
        } catch (const NativeError& error) {
            log_status(error.what(), error.code);
        } catch (...) {
            log_status("unexpected sign-in error", ERROR_GEN_FAILURE);
        }
        SecureZeroMemory(code_a.data(), code_a.size());
        SecureZeroMemory(code_b.data(), code_b.size());
        if (!credentials.empty()) SecureZeroMemory(credentials.data(), credentials.size());
        *icon = CPSI_ERROR;
        return copy_text(L"Sign-in failed. Enter two fresh codes and try again.", status);
    }

    HRESULT STDMETHODCALLTYPE ReportResult(NTSTATUS status, NTSTATUS substatus, LPWSTR* text,
                                              CREDENTIAL_PROVIDER_STATUS_ICON* icon) override {
        clear_codes(false);
        *text = nullptr;
        *icon = CPSI_NONE;
        log_status("Kerberos sign-in status", static_cast<DWORD>(status));
        if (substatus) log_status("Kerberos sign-in substatus", static_cast<DWORD>(substatus));
        return S_OK;
    }
};

class Provider final : public ICredentialProvider, public ICredentialProviderSetUserArray {
    std::atomic_ulong references{1};
    Credential* credential = nullptr;

public:
    Provider() { ++instances; }
    ~Provider() { if (credential) credential->Release(); --instances; }
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void** object) override {
        if (!object) return E_POINTER;
        *object = nullptr;
        if (iid == IID_IUnknown || iid == __uuidof(ICredentialProvider))
            *object = static_cast<ICredentialProvider*>(this);
        else if (iid == __uuidof(ICredentialProviderSetUserArray))
            *object = static_cast<ICredentialProviderSetUserArray*>(this);
        else return E_NOINTERFACE;
        AddRef();
        return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++references; }
    ULONG STDMETHODCALLTYPE Release() override {
        ULONG remaining = --references;
        if (!remaining) delete this;
        return remaining;
    }
    HRESULT STDMETHODCALLTYPE SetUserArray(ICredentialProviderUserArray*) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE SetUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO scenario, DWORD) override {
        log_status("Winlogon usage scenario", static_cast<DWORD>(scenario));
        if (scenario != CPUS_LOGON) return E_NOTIMPL;
        if (!credential) credential = new (std::nothrow) Credential();
        return credential ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT STDMETHODCALLTYPE SetSerialization(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION*) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE Advise(ICredentialProviderEvents*, UINT_PTR) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE UnAdvise() override { return S_OK; }
    HRESULT STDMETHODCALLTYPE GetFieldDescriptorCount(DWORD* count) override { *count = FieldCount; return S_OK; }
    HRESULT STDMETHODCALLTYPE GetFieldDescriptorAt(DWORD index, CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR** output) override {
        *output = nullptr;
        if (index >= FieldCount) return E_INVALIDARG;
        auto* descriptor = static_cast<CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR*>(CoTaskMemAlloc(sizeof(**output)));
        if (!descriptor) return E_OUTOFMEMORY;
        *descriptor = {};
        descriptor->dwFieldID = index;
        descriptor->cpft = fields[index].type;
        if (index == Logo) descriptor->guidFieldType = logo_type;
        if (index == Title) descriptor->guidFieldType = label_type;
        HRESULT result = copy_text(fields[index].label, &descriptor->pszLabel);
        if (FAILED(result)) { CoTaskMemFree(descriptor); return result; }
        *output = descriptor;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE GetCredentialCount(DWORD* count, DWORD* index, BOOL* auto_logon) override {
        *count = credential ? 1 : 0;
        *index = CREDENTIAL_PROVIDER_NO_DEFAULT;
        *auto_logon = FALSE;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE GetCredentialAt(DWORD index, ICredentialProviderCredential** output) override {
        if (index || !credential) return E_INVALIDARG;
        *output = credential;
        credential->AddRef();
        return S_OK;
    }
};

class Factory final : public IClassFactory {
    std::atomic_ulong references{1};
public:
    Factory() { ++instances; }
    ~Factory() { --instances; }
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void** object) override {
        if (!object) return E_POINTER;
        *object = nullptr;
        if (iid != IID_IUnknown && iid != IID_IClassFactory) return E_NOINTERFACE;
        *object = static_cast<IClassFactory*>(this);
        AddRef();
        return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++references; }
    ULONG STDMETHODCALLTYPE Release() override {
        ULONG remaining = --references;
        if (!remaining) delete this;
        return remaining;
    }
    HRESULT STDMETHODCALLTYPE CreateInstance(IUnknown* outer, REFIID iid, void** output) override {
        if (!output) return E_POINTER;
        *output = nullptr;
        if (outer) return CLASS_E_NOAGGREGATION;
        auto* provider = new (std::nothrow) Provider();
        if (!provider) return E_OUTOFMEMORY;
        HRESULT result = provider->QueryInterface(iid, output);
        provider->Release();
        return result;
    }
    HRESULT STDMETHODCALLTYPE LockServer(BOOL locked) override {
        if (locked) ++locks;
        else --locks;
        return S_OK;
    }
};

} // namespace

extern "C" __declspec(dllexport) HRESULT WINAPI DllGetClassObject(REFCLSID clsid, REFIID iid, void** output) {
    if (!output) return E_POINTER;
    *output = nullptr;
    if (clsid != provider_id) return CLASS_E_CLASSNOTAVAILABLE;
    auto* factory = new (std::nothrow) Factory();
    if (!factory) return E_OUTOFMEMORY;
    HRESULT result = factory->QueryInterface(iid, output);
    factory->Release();
    return result;
}

extern "C" __declspec(dllexport) HRESULT WINAPI DllCanUnloadNow() {
    return instances.load() == 0 && locks.load() == 0 ? S_OK : S_FALSE;
}
