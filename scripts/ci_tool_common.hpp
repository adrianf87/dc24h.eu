#pragma once

// Shared, dependency-free (apart from the vendored JSON header) primitives for
// bounded CI evidence tools. No test output, XML body or private paths are logged.
#include "stage3/third_party/json.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cmath>
#include <cctype>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include <fcntl.h>
#include <unistd.h>

namespace ci_tool {
namespace fs = std::filesystem;
using Json = nlohmann::json;

inline void require(bool condition, std::string_view error) {
    if (!condition) throw std::runtime_error(std::string(error));
}

inline std::map<std::string, std::string> arguments(
    int argc, char** argv, std::initializer_list<std::string_view> required) {
    require(argc == static_cast<int>(1 + required.size() * 2), "Incorrect command arguments");
    std::map<std::string, std::string> result;
    for (int i = 1; i < argc; i += 2) {
        const std::string key = argv[i];
        require(std::find(required.begin(), required.end(), key) != required.end() &&
                argv[i + 1][0] != '\0' && result.emplace(key, argv[i + 1]).second,
                "Unknown, missing or duplicated option");
    }
    return result;
}

inline bool valid_sha(std::string_view sha, bool nonzero = false) {
    if (sha.size() != 40) return false;
    bool has_nonzero = false;
    for (const char ch : sha) {
        if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) return false;
        has_nonzero |= ch != '0';
    }
    return !nonzero || has_nonzero;
}

inline bool valid_suite(std::string_view suite) {
    if (suite.empty() || suite.size() > 80) return false;
    for (const unsigned char ch : suite)
        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
              (ch >= '0' && ch <= '9') || ch == '_' || ch == '.' || ch == '-'))
            return false;
    return true;
}

inline bool ubuntu_image(std::string_view image) {
    return image == "ubuntu-22.04" || image == "ubuntu-24.04" || image == "ubuntu-26.04";
}

inline std::string read_file(const fs::path& path, std::uintmax_t max_size) {
    std::error_code error;
    require(fs::is_regular_file(path, error) && !error, "Missing or invalid evidence file");
    const auto size = fs::file_size(path, error);
    require(!error && size <= max_size, "Missing or oversized evidence file");
    std::ifstream stream(path, std::ios::binary);
    require(static_cast<bool>(stream), "Cannot open evidence file");
    std::string content{std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>()};
    require(!stream.bad() && content.size() <= max_size, "Cannot read bounded evidence file");
    return content;
}

inline Json read_json(const fs::path& path, std::uintmax_t max_size = 10 * 1024 * 1024) {
    return Json::parse(read_file(path, max_size));
}

// Python json.dumps(sort_keys=True) compatible whitespace for existing
// machine-readable stdout consumers; object keys are sorted by Json's map.
inline std::string compact_json(const Json& value) {
    if (value.is_array()) {
        std::string result = "[";
        for (const auto& element : value) {
            if (result.size() > 1) result += ", ";
            result += compact_json(element);
        }
        return result + ']';
    }
    if (value.is_object()) {
        std::string result = "{";
        for (auto it = value.begin(); it != value.end(); ++it) {
            if (result.size() > 1) result += ", ";
            result += Json(it.key()).dump() + ": " + compact_json(it.value());
        }
        return result + '}';
    }
    return value.dump();
}

inline void write_exclusive(const fs::path& path, const Json& report) {
    if (!path.parent_path().empty()) fs::create_directories(path.parent_path());
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    require(fd >= 0, "Cannot create exclusive report output");
    struct Closer { int handle; ~Closer() { ::close(handle); } } closer{fd};
    const std::string content = report.dump(2) + "\n";
    std::size_t used = 0;
    while (used < content.size()) {
        const auto count = ::write(fd, content.data() + used, content.size() - used);
        if (count < 0 && errno == EINTR) continue;
        require(count > 0, "Cannot write report output");
        used += static_cast<std::size_t>(count);
    }
}

inline double number(const Json& value, std::string_view context, double minimum = 0) {
    require(value.is_number(), context);
    const auto result = value.get<double>();
    require(std::isfinite(result) && result >= minimum, context);
    return result;
}

inline const Json& required(const Json& value, const char* key) {
    require(value.is_object() && value.contains(key), "Missing required evidence field");
    return value.at(key);
}

struct XmlNode {
    std::string tag;
    std::map<std::string, std::string> attrs;
    std::vector<std::size_t> children;
    std::string text;
};

class XmlDocument {
    std::string data_;
    std::size_t at_ = 0;
    std::vector<std::size_t> stack_;
    std::size_t roots_ = 0;

    void whitespace() {
        while (at_ < data_.size() && std::isspace(static_cast<unsigned char>(data_[at_]))) ++at_;
    }
    bool prefix(std::string_view value) const {
        return data_.compare(at_, value.size(), value) == 0;
    }
    std::string name() {
        const auto start = at_;
        require(at_ < data_.size() &&
                (std::isalpha(static_cast<unsigned char>(data_[at_])) ||
                 data_[at_] == '_' || data_[at_] == ':'), "Invalid JUnit XML name");
        while (at_ < data_.size()) {
            const unsigned char ch = data_[at_];
            if (!(std::isalnum(ch) || ch == '_' || ch == ':' || ch == '-' || ch == '.')) break;
            ++at_;
        }
        require(at_ > start, "Malformed JUnit XML element");
        return data_.substr(start, at_ - start);
    }
    void skip_until(std::string_view mark) {
        const auto end = data_.find(mark, at_);
        require(end != std::string::npos, "Unterminated JUnit XML construct");
        at_ = end + mark.size();
    }
    static void entities(std::string_view text) {
        for (std::size_t i = 0; i < text.size(); ++i) {
            if (text[i] != '&') continue;
            const auto end = text.find(';', i + 1);
            require(end != std::string_view::npos && end - i <= 12,
                    "Malformed JUnit XML entity");
            const auto entity = text.substr(i + 1, end - i - 1);
            bool valid = entity == "amp" || entity == "lt" || entity == "gt" ||
                         entity == "quot" || entity == "apos";
            if (!valid && entity.size() > 1 && entity[0] == '#') {
                const bool hex = entity.size() > 2 && entity[1] == 'x';
                const auto begin = hex ? 2u : 1u;
                valid = begin < entity.size();
                for (std::size_t j = begin; j < entity.size(); ++j) {
                    const unsigned char ch = entity[j];
                    valid &= (ch >= '0' && ch <= '9') ||
                        (hex && ((ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')));
                }
            }
            require(valid, "Unsupported JUnit XML entity");
            i = end;
        }
    }
public:
    std::vector<XmlNode> nodes;
    explicit XmlDocument(std::string source) : data_(std::move(source)) {
        if (data_.compare(0, 3, "\xef\xbb\xbf") == 0) at_ = 3;
        while (at_ < data_.size()) {
            if (data_[at_] != '<') {
                const auto next = data_.find('<', at_);
                const auto end = next == std::string::npos ? data_.size() : next;
                const std::string_view content(data_.data() + at_, end - at_);
                entities(content);
                if (stack_.empty()) for (const unsigned char ch : content)
                    require(std::isspace(ch), "Text outside JUnit XML root");
                else nodes[stack_.back()].text.append(content);
                at_ = end;
                continue;
            }
            if (prefix("<!--")) { at_ += 4; skip_until("-->"); continue; }
            if (prefix("<?")) { at_ += 2; skip_until("?>"); continue; }
            if (prefix("<![CDATA[")) {
                at_ += 9;
                const auto end = data_.find("]]>", at_);
                require(end != std::string::npos && !stack_.empty(),
                        "Malformed JUnit CDATA section");
                nodes[stack_.back()].text.append(data_, at_, end - at_);
                at_ = end + 3;
                continue;
            }
            require(!prefix("<!"), "DTD and external entities are forbidden in JUnit");
            if (prefix("</")) {
                at_ += 2;
                const auto closing = name();
                whitespace();
                require(at_ < data_.size() && data_[at_++] == '>' && !stack_.empty() &&
                        nodes[stack_.back()].tag == closing, "Mismatched JUnit XML closing tag");
                stack_.pop_back();
                continue;
            }
            ++at_;
            auto tag = name();
            XmlNode node{std::move(tag), {}, {}, {}};
            bool self_close = false;
            while (true) {
                whitespace();
                require(at_ < data_.size(), "Unterminated JUnit XML element");
                if (data_[at_] == '>') { ++at_; break; }
                if (prefix("/>")) { at_ += 2; self_close = true; break; }
                const auto key = name();
                whitespace();
                require(at_ < data_.size() && data_[at_++] == '=', "Malformed JUnit XML attribute");
                whitespace();
                require(at_ < data_.size() && (data_[at_] == '\'' || data_[at_] == '"'),
                        "Malformed JUnit XML quoted attribute");
                const char quote = data_[at_++];
                const auto start = at_;
                const auto end = data_.find(quote, start);
                require(end != std::string::npos && data_.find('<', start) >= end,
                        "Malformed JUnit XML attribute content");
                at_ = end + 1;
                const auto value = data_.substr(start, end - start);
                entities(value);
                require(node.attrs.emplace(key, value).second,
                        "Duplicate JUnit XML attribute");
            }
            const auto index = nodes.size();
            if (stack_.empty()) ++roots_;
            else nodes[stack_.back()].children.push_back(index);
            nodes.push_back(std::move(node));
            require(roots_ == 1, "Multiple JUnit XML roots");
            if (!self_close) stack_.push_back(index);
        }
        require(stack_.empty() && roots_ == 1 &&
                (nodes[0].tag == "testsuite" || nodes[0].tag == "testsuites"),
                "Unexpected or unclosed JUnit XML root");
    }
    std::vector<std::size_t> cases() const {
        std::vector<std::size_t> result;
        for (std::size_t i = 0; i < nodes.size(); ++i)
            if (nodes[i].tag == "testcase") result.push_back(i);
        require(!result.empty(), "JUnit report contains no tests");
        return result;
    }
    bool child_tag(std::size_t index, std::string_view tag) const {
        for (const auto child : nodes[index].children)
            if (nodes[child].tag == tag) return true;
        return false;
    }
};
} // namespace ci_tool
