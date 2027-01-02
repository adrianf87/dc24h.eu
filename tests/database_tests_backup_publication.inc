void backup_publication(const std::filesystem::path& directory) {
    namespace fs = std::filesystem;
    using dc24h::database::backup_detail::Destination;
    using dc24h::database::backup_detail::read_private_backup;
    require(fs::create_directory(directory));
    const auto target = directory / "archive.bk";
    constexpr std::string_view contents = "isolated backup fixture";
    {
        Destination interrupted(target.string());
        interrupted.emit(contents.data(), contents.size());
        require(!fs::exists(target));
    }
    require(fs::is_empty(directory));
    {
        Destination competing(target.string());
        competing.emit(contents.data(), contents.size());
        competing.finish();
        require(!fs::exists(target));
        std::ofstream(target) << "operator file";
        const auto syncs = directory_sync_calls;
        rename_flag_unsupported = true;
        rejects([&] { competing.publish(); }, "Database backup refused");
        require(!rename_flag_unsupported && directory_sync_calls == syncs);
    }
    require(std::distance(fs::directory_iterator(directory), fs::directory_iterator{}) == 1);
    {
        std::ifstream existing(target);
        std::string line;
        require(std::getline(existing, line) && line == "operator file");
    }
    require(fs::remove(target));
    Destination complete(target.string());
    complete.emit(contents.data(), contents.size());
    complete.finish();
    complete.publish();
    require(read_private_backup(target.string()) == contents);

    const auto fallback_target = directory / "fallback.bk";
    {
        Destination fallback(fallback_target.string());
        fallback.emit(contents.data(), contents.size());
        rename_flag_unsupported = true;
        directory_sync_failed = true;
        fallback.finish();
        rejects([&] { fallback.publish(); }, "Database backup published but directory sync failed");
        require(!rename_flag_unsupported && !directory_sync_failed);
    }
    require(read_private_backup(fallback_target.string()) == contents);

    const auto slow_cleanup_target = directory / "cleanup.bk";
    const auto syncs = directory_sync_calls;
    {
        Destination fallback(slow_cleanup_target.string());
        fallback.emit(contents.data(), contents.size());
        fallback.finish();
        rename_flag_unsupported = true;
        staging_removal_failed = true;
        rejects([&] { fallback.publish(); }, "Database backup published but temporary name removal failed");
        require(!rename_flag_unsupported && !staging_removal_failed);
        require(directory_sync_calls == syncs + 1);
        require(fs::hard_link_count(slow_cleanup_target) == 2);
    }
    require(directory_sync_calls == syncs + 2);
    require(fs::hard_link_count(slow_cleanup_target) == 1);
    require(read_private_backup(slow_cleanup_target.string()) == contents);
    require(std::distance(fs::directory_iterator(directory), fs::directory_iterator{}) == 3);
}
