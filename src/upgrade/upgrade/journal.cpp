#include "internal.hpp"

namespace dc24h::upgrade {
using namespace upgrade_detail;

namespace {
using storage::FileDescriptor;

void write_all(int fd, std::string_view data) {
    while (!data.empty()) {
        const auto written = ::write(fd, data.data(), data.size());
        if (written < 0 && errno == EINTR) {
            continue;
        }
        require(written > 0, "Cannot write upgrade journal");
        data.remove_prefix(static_cast<std::size_t>(written));
    }
}

class TemporaryJournal {
public:
    explicit TemporaryJournal(const fs::path& folder)
        : path_((folder / ".upgrade-XXXXXX").string()), output_(::mkostemp(path_.data(), O_CLOEXEC)) {
        require(static_cast<bool>(output_), "Cannot create temporary upgrade journal");
    }

    ~TemporaryJournal() {
        (void)::unlink(path_.c_str());
    }

    void publish(const fs::path& target, std::string_view data) const {
        write_all(output_.get(), data);
        require(sync_file(output_.get()) && ::rename(path_.c_str(), target.c_str()) == 0,
                "Cannot publish upgrade journal");
    }

private:
    std::string path_;
    FileDescriptor output_;
};

Json read_journal(const fs::path& folder) {
    const auto target = folder / "upgrade.json";
    Json data = Json::object();
    if (present(target)) {
        std::ifstream previous(target);
        require(previous.good(), "Cannot read upgrade journal");
        previous >> data;
    }
    require(data.is_object(), "Invalid upgrade journal");
    return data;
}

void write_journal(const fs::path& folder, std::string_view phase, Json& data) {
    data["phase"] = phase;
    const TemporaryJournal temporary(folder);
    temporary.publish(folder / "upgrade.json", data.dump(2) + '\n');
    const FileDescriptor directory(::open(folder.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    require(directory && sync_file(directory.get()), "Cannot sync upgrade journal directory");
}
} // namespace

void journal(const fs::path& folder, std::string_view phase, const Json& fields) {
    auto data = read_journal(folder);
    require(fields.is_object(), "Invalid upgrade journal fields");
    data.update(fields);
    write_journal(folder, phase, data);
}

void upgrade_detail::journal_quarantine(const fs::path& folder, const fs::path& target) {
    auto data = read_journal(folder);
    auto& quarantine = data["quarantine"];
    require(quarantine.is_array() || quarantine.is_null(), "Invalid upgrade quarantine journal");
    quarantine.push_back(target.string());
    write_journal(folder, "rollback-files", data);
}

} // namespace dc24h::upgrade
