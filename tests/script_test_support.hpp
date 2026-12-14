#pragma once

#include "installer_test_support.hpp"

namespace script_test {
using namespace installer_test;

class ReleasedGil {
public:
    ReleasedGil() : state_(PyEval_SaveThread()) {}
    ReleasedGil(const ReleasedGil&) = delete;
    ReleasedGil& operator=(const ReleasedGil&) = delete;
    ~ReleasedGil() { PyEval_RestoreThread(state_); }

private:
    PyThreadState* state_;
};

class AcquiredGil {
public:
    AcquiredGil() : state_(PyGILState_Ensure()) {}
    AcquiredGil(const AcquiredGil&) = delete;
    AcquiredGil& operator=(const AcquiredGil&) = delete;
    ~AcquiredGil() { PyGILState_Release(state_); }

private:
    PyGILState_STATE state_;
};

using Callback = std::function<Object(const Object&, const Object&)>;

inline PyObject* invoke_callback(PyObject* self, PyObject* args, PyObject* keywords) {
    auto* function = static_cast<Callback*>(PyCapsule_GetPointer(self, "dc24h.test.callback"));
    if (!function) {
        return nullptr;
    }
    try {
        const auto result = (*function)(Object::borrow(args), keywords ? Object::borrow(keywords) : dict());
        if (PyErr_Occurred()) {
            return nullptr;
        }
        Py_INCREF(result.get());
        return result.get();
    } catch (const std::exception& error) {
        if (!PyErr_Occurred()) {
            PyErr_SetString(PyExc_RuntimeError, error.what());
        }
        return nullptr;
    }
}

inline Object callback(Callback function) {
    const auto destroy = [](PyObject* capsule) {
        delete static_cast<Callback*>(PyCapsule_GetPointer(capsule, "dc24h.test.callback"));
    };
    auto owned = std::make_unique<Callback>(std::move(function));
    const auto capsule = Object::take(PyCapsule_New(owned.get(), "dc24h.test.callback", destroy));
    owned.release();
    // CPython's callback declaration uses a generic function pointer.
    static PyMethodDef definition{"fixture", reinterpret_cast<PyCFunction>(reinterpret_cast<void (*)()>(invoke_callback)), METH_VARARGS | METH_KEYWORDS, nullptr};
    return Object::take(PyCFunction_New(&definition, capsule.get()));
}

inline Object number(long long value) { return Object::take(PyLong_FromLongLong(value)); }

inline long long integer(const Object& value) {
    const auto result = PyLong_AsLongLong(value.get());
    if (result == -1 && PyErr_Occurred()) {
        python_error();
    }
    return result;
}

inline void rejects_with(auto operation, std::string_view expected) {
    try {
        operation();
    } catch (const PythonError& error) {
        require(std::string_view(error.what()).find(expected) != std::string_view::npos, error.what());
        return;
    }
    throw std::runtime_error("Expected script refusal: " + std::string(expected));
}

} // namespace script_test
