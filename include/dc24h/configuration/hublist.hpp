#pragma once

#include "dc24h/hublist/settings.hpp"

#include <functional>
#include <memory>
#include <mutex>
#include <string>

namespace dc24h::configuration {
struct Settings;
class HubProfile;

class Hublist final {
public:
    explicit Hublist(const Settings& settings);
    [[nodiscard]] std::shared_ptr<const hublist::Settings> get() const noexcept;
    [[nodiscard]] bool editable() const noexcept { return !filename_.empty(); }
    void update(hublist::Settings settings);
    void edit(const std::function<void(hublist::Settings&)>& change);
private:
    friend void reload_hub_files(const Settings&, HubProfile&, Hublist&);
    std::string filename_;
    std::mutex write_mutex_;
    std::string file_bytes_;
    hublist::FailoverAddresses failover_addresses_;
    std::shared_ptr<const hublist::Settings> current_;
};
}
