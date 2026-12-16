#pragma once

// The installed entry points still use CPython. Call their real functions
// from native fixtures without a separate Python test program or source code.
#define PY_SSIZE_T_CLEAN
#include <Python.h>

#include "process_test_command.hpp"

#include <iostream>

#if defined(DC24H_SANITIZE_ADDRESS)
#include <sanitizer/lsan_interface.h>
#endif

namespace installer_test {
using namespace process_test;

// System CPython can retain runtime and module allocations after finalization.
// Ignore those imports and initialization while tracking allocations made by the tests.
struct InterpreterStartup {
    InterpreterStartup() {
#if defined(DC24H_SANITIZE_ADDRESS)
        __lsan_disable();
#endif
    }
    ~InterpreterStartup() {
#if defined(DC24H_SANITIZE_ADDRESS)
        __lsan_enable();
#endif
    }
};

class PythonError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

[[noreturn]] inline void python_error() {
    PyObject* type = nullptr;
    PyObject* value = nullptr;
    PyObject* trace = nullptr;
    PyErr_Fetch(&type, &value, &trace);
    PyErr_NormalizeException(&type, &value, &trace);
    const auto* name = type && PyType_Check(type) ? reinterpret_cast<PyTypeObject*>(type)->tp_name : "Python error";
    PyObject* message = value ? PyObject_Str(value) : nullptr;
    const auto* bytes = message ? PyUnicode_AsUTF8(message) : nullptr;
    const auto description = std::string(name) + ": " + (bytes ? bytes : "installer operation failed");
    Py_XDECREF(message);
    Py_XDECREF(trace);
    Py_XDECREF(value);
    Py_XDECREF(type);
    PyErr_Clear();
    throw PythonError(description);
}

inline void checked(int result) {
    if (result < 0) {
        python_error();
    }
}

class Object {
public:
    static Object take(PyObject* pointer) {
        if (!pointer) {
            python_error();
        }
        return Object(pointer);
    }
    static Object borrow(PyObject* pointer) {
        if (!pointer) {
            python_error();
        }
        Py_INCREF(pointer);
        return Object(pointer);
    }

    Object(const char* text) : Object(std::string_view(text)) {}
    Object(std::string_view text) : Object(take(PyUnicode_FromStringAndSize(text.data(), static_cast<Py_ssize_t>(text.size())))) {}
    Object(const std::string& text) : Object(std::string_view(text)) {}
    Object(bool value) : Object(borrow(value ? Py_True : Py_False)) {}
    Object(int value) : Object(take(PyLong_FromLong(value))) {}
    Object(const Object& other) : Object(borrow(other.pointer_)) {}
    Object(Object&& other) noexcept : pointer_(std::exchange(other.pointer_, nullptr)) {}
    Object& operator=(Object other) noexcept {
        std::swap(pointer_, other.pointer_);
        return *this;
    }
    ~Object() { Py_XDECREF(pointer_); }

    PyObject* get() const { return pointer_; }
    Object attr(const char* name) const { return take(PyObject_GetAttrString(pointer_, name)); }
    void set_attr(const char* name, const Object& value) const { checked(PyObject_SetAttrString(pointer_, name, value.get())); }
    Object item(const Object& key) const { return take(PyObject_GetItem(pointer_, key.get())); }
    void set(const Object& key, const Object& value) const { checked(PyObject_SetItem(pointer_, key.get(), value.get())); }
    bool is(const Object& other) const { return pointer_ == other.pointer_; }
    bool equal(const Object& other) const {
        const auto result = PyObject_RichCompareBool(pointer_, other.get(), Py_EQ);
        checked(result);
        return result != 0;
    }
    bool truth() const {
        const auto result = PyObject_IsTrue(pointer_);
        checked(result);
        return result != 0;
    }
    std::string str() const {
        if (PyBytes_Check(pointer_)) {
            return {PyBytes_AS_STRING(pointer_), static_cast<std::size_t>(PyBytes_GET_SIZE(pointer_))};
        }
        const auto text = take(PyObject_Str(pointer_));
        Py_ssize_t size = 0;
        const auto* data = PyUnicode_AsUTF8AndSize(text.get(), &size);
        if (!data) {
            python_error();
        }
        return {data, static_cast<std::size_t>(size)};
    }
    std::vector<Object> sequence() const {
        const auto items = take(PySequence_Fast(pointer_, "Expected an ordered sequence"));
        std::vector<Object> result;
        for (Py_ssize_t index = 0; index < PySequence_Fast_GET_SIZE(items.get()); ++index) {
            result.push_back(borrow(PySequence_Fast_GET_ITEM(items.get(), index)));
        }
        return result;
    }

private:
    explicit Object(PyObject* pointer) : pointer_(pointer) {}
    PyObject* pointer_;
};

inline Object none() { return Object::borrow(Py_None); }
inline Object bytes(std::string_view text) {
    return Object::take(PyBytes_FromStringAndSize(text.data(), static_cast<Py_ssize_t>(text.size())));
}

using Fields = std::initializer_list<std::pair<const char*, Object>>;

inline Object dict(Fields fields = {}) {
    auto result = Object::take(PyDict_New());
    for (const auto& [key, value] : fields) {
        result.set(key, value);
    }
    return result;
}

inline Object tuple(std::initializer_list<Object> values) {
    auto result = Object::take(PyTuple_New(static_cast<Py_ssize_t>(values.size())));
    Py_ssize_t index = 0;
    for (const auto& value : values) {
        Py_INCREF(value.get());
        PyTuple_SET_ITEM(result.get(), index++, value.get());
    }
    return result;
}

inline Object list(std::initializer_list<Object> values) {
    return Object::take(PySequence_List(tuple(values).get()));
}

inline Object call(const Object& function, std::initializer_list<Object> args = {}, Fields keywords = {}) {
    return Object::take(PyObject_Call(function.get(), tuple(args).get(), dict(keywords).get()));
}

inline Object module(const char* name) {
    PyObject* imported;
    {
        const InterpreterStartup startup;
        imported = PyImport_ImportModule(name);
    }
    return Object::take(imported);
}

inline Object path(const fs::path& value) {
    return call(module("pathlib").attr("Path"), {value.string()});
}

inline Object copy(const Object& mapping, Fields fields = {}) {
    auto result = Object::take(PyDict_Copy(mapping.get()));
    for (const auto& [key, value] : fields) {
        result.set(key, value);
    }
    return result;
}

class Patch {
public:
    Patch(const Object& object, const char* name, const Object& value)
        : object_(object), name_(name), original_(object.attr(name)) {
        object_.set_attr(name_, value);
    }
    Patch(const Patch&) = delete;
    Patch& operator=(const Patch&) = delete;
    ~Patch() {
        if (PyObject_SetAttrString(object_.get(), name_, original_.get()) < 0) {
            PyErr_Clear();
        }
    }

private:
    Object object_;
    const char* name_;
    Object original_;
};

inline Object mock(Fields fields = {}) {
    return call(module("unittest.mock").attr("Mock"), {}, fields);
}

inline Object response(Fields fields = {}) {
    return call(module("types").attr("SimpleNamespace"), {}, fields);
}

inline void equals(const Object& actual, const Object& expected,
                   std::source_location where = std::source_location::current()) {
    require(actual.equal(expected), "Unexpected installer fixture value", where);
}

inline void rejects(auto action, std::string_view reason = {},
                    std::source_location where = std::source_location::current()) {
    try {
        action();
    } catch (const PythonError& error) {
        const std::string_view message = error.what();
        require(message.starts_with("InstallationError:") || message.starts_with("UpgradeError:") ||
                message.starts_with("CertificateError:"), message, where);
        require(message.find(reason) != message.npos, message, where);
        return;
    }
    require(false, "Installer accepted an invalid fixture", where);
}

inline int run_installer_tests(int argc, char** argv, auto test) {
    try {
        require(argc == 2 || argc == 3, "Expected the source tree and optional OpenSSL executable");
        {
            const InterpreterStartup startup;
            PyConfig config;
            PyConfig_InitIsolatedConfig(&config);
            config.write_bytecode = 0;
            const auto status = Py_InitializeFromConfig(&config);
            PyConfig_Clear(&config);
            require(!PyStatus_Exception(status), "Cannot initialize installer runtime");
        }
        try {
            const fs::path root = argv[1];
            checked(PyList_Insert(module("sys").attr("path").get(), 0, Object((root / "scripts").string()).get()));
            test(root, argc == 3 ? argv[2] : "");
        } catch (...) {
            Py_FinalizeEx();
            throw;
        }
        return Py_FinalizeEx() == 0 ? 0 : 1;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}

} // namespace installer_test
