struct MissingFile : std::runtime_error { MissingFile() : std::runtime_error("Missing private file") {} };
[[noreturn]] void refused() { throw std::runtime_error("Windows private file operation refused"); }
void checked(napi_status status) { if (status != napi_ok) { refused(); } }

struct PrivateFile {
    LocalPath parent;
    Handle file;
    bool append{};
};

struct Arguments {
    napi_env env;
    std::array<napi_value, 5> values{};

    Arguments(napi_env environment, napi_callback_info info, std::size_t count) : env(environment) {
        auto provided = values.size();
        checked(napi_get_cb_info(env, info, &provided, values.data(), nullptr, nullptr));
        if (provided != count) { refused(); }
    }

    std::wstring string(std::size_t index) const {
        std::size_t count{};
        checked(napi_get_value_string_utf16(env, values[index], nullptr, 0, &count));
        if (!count || count > 32767) { refused(); }
        std::u16string result(count, 0);
        checked(napi_get_value_string_utf16(env, values[index], result.data(), result.size() + 1, &count));
        if (result.find(u'\0') != result.npos) { refused(); }
        return {result.begin(), result.end()};
    }

    int number(std::size_t index) const {
        double value{};
        checked(napi_get_value_double(env, values[index], &value));
        if (!(value >= -1 && value <= max_bytes) || value != static_cast<int>(value)) { refused(); }
        return static_cast<int>(value);
    }

    PrivateFile& file() const {
        void* value{};
        checked(napi_get_value_external(env, values[0], &value));
        if (!value) { refused(); }
        return *static_cast<PrivateFile*>(value);
    }
};

napi_value number(napi_env env, double value) {
    napi_value result{};
    checked(napi_create_double(env, value, &result));
    return result;
}

template<class Work>
napi_value perform(napi_env env, Work work) noexcept {
    try { return work(); }
    catch (const MissingFile&) { napi_throw_error(env, "ENOENT", "Missing private file"); }
    catch (...) { napi_throw_error(env, nullptr, "Windows private file operation refused"); }
    return nullptr;
}

bool is_admin() {
    alignas(DWORD) std::array<BYTE, SECURITY_MAX_SID_SIZE> sid{};
    DWORD size = static_cast<DWORD>(sid.size());
    BOOL member{};
    return CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, sid.data(), &size) &&
        CheckTokenMembership(nullptr, sid.data(), &member) && member;
}

void assign_administrator_owner(HANDLE file) {
    alignas(DWORD) std::array<BYTE, SECURITY_MAX_SID_SIZE> sid{};
    DWORD size = static_cast<DWORD>(sid.size());
    if (!CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, sid.data(), &size) ||
        SetSecurityInfo(file, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, sid.data(), nullptr, nullptr, nullptr) != ERROR_SUCCESS) { refused(); }
}

std::wstring as_sid(PSID sid) {
    PWSTR label{};
    if (!IsValidSid(sid) || !ConvertSidToStringSidW(sid, &label)) { refused(); }
    const std::unique_ptr<void, decltype(&LocalFree)> guard(label, LocalFree);
    return label;
}

std::wstring remote_sid() {
    alignas(DWORD) std::array<BYTE, SECURITY_MAX_SID_SIZE> sid{};
    std::array<wchar_t, 256> domain{};
    DWORD size = static_cast<DWORD>(sid.size()), length = static_cast<DWORD>(domain.size());
    SID_NAME_USE use{};
    return LookupAccountNameW(nullptr, L"NT SERVICE\\dc24h-remote", sid.data(), &size, domain.data(), &length, &use)
        ? as_sid(sid.data()) : std::wstring{};
}
