void unfinished_input_is_cleansed() {
    constexpr std::string_view partial = "HPAS fixture-proof";
    const std::string full_frame(max_frame_bytes, 'x');
    const auto before = cleansed_bytes;
    StreamDecoder decoder;

    require(!decoder.feed_part(partial, false) && decoder.buffered_bytes() == partial.size());
    require(decoder.finish() == ParseError::truncated_frame);
    require(cleansed_bytes == before + partial.size() && decoder.buffered_bytes() == 0);

    require(!decoder.feed_part(partial, false));
    const auto rejected = decoder.feed_part(full_frame, true);
    require(rejected == ParseResult{ParseError::frame_too_long});
    require(cleansed_bytes == before + 2 * partial.size() && decoder.buffered_bytes() == 0);

    require(!decoder.feed_part(partial, false));
    bool allocation_failed = false;
    try {
        fail_after = 0;
        (void)decoder.feed_part(std::string_view(full_frame).substr(0, 512), true);
    } catch (const std::bad_alloc&) {
        allocation_failed = true;
    }
    fail_after = -1;
    require(allocation_failed && !decoder.in_progress());
    require(cleansed_bytes == before + 3 * partial.size());

    {
        StreamDecoder unfinished;
        require(!unfinished.feed_part(partial, false));
    }
    require(cleansed_bytes == before + 4 * partial.size() && scrubbed);
}
