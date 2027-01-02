#pragma once

#include "beta_test_support.hpp"

namespace beta_test {

class SourceChecks {
public:
    explicit SourceChecks(fs::path root) : root_(std::move(root)) {}

    const fs::path& root() const { return root_; }

    void expect(bool condition, std::string message) {
        if (!condition) {
            errors_.push_back(std::move(message));
        }
    }

    std::string check(const fs::path& path, std::initializer_list<std::string_view> expected = {},
                      std::initializer_list<std::string_view> absent = {}) {
        const auto text = read_file(root_ / path);
        expect(!text.starts_with("\xef\xbb\xbf") && text.find("\xef\xbf\xbd") == text.npos,
               path.string() + " contains a UTF-8 BOM or replacement character");
        for (const auto phrase : expected) {
            expect(text.find(phrase) != text.npos, path.string() + " is missing " + std::string(phrase));
        }
        for (const auto phrase : absent) {
            expect(text.find(phrase) == text.npos, path.string() + " contains " + std::string(phrase));
        }
        return text;
    }

    std::string check_group(std::initializer_list<fs::path> files,
                            std::initializer_list<std::string_view> expected,
                            std::initializer_list<std::string_view> absent = {}) {
        std::string source;
        std::string names;
        for (const auto& file : files) {
            source += check(file, {}, absent) + '\n';
            if (!names.empty()) { names += ", "; }
            names += file.string();
        }
        for (const auto phrase : expected) {
            expect(source.find(phrase) != source.npos, names + " missing " + std::string(phrase));
        }
        return source;
    }

    std::size_t sql_file_count(const fs::path& path) const {
        std::size_t count = 0;
        for (const auto& entry : fs::directory_iterator(root_ / path)) {
            count += entry.is_regular_file() && entry.path().extension() == ".sql";
        }
        return count;
    }

    void finish() const {
        std::string message;
        for (const auto& error : errors_) {
            message += '\n' + error;
        }
        require(errors_.empty(), message);
    }

private:
    fs::path root_;
    std::vector<std::string> errors_;
};

} // namespace beta_test
