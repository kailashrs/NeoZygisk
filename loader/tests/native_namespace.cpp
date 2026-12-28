// Offline host test. No access to procfs or a running Android system.
#include <cassert>
#include <sstream>

#include "main.hpp"
#include "mount_privacy.hpp"
#include "native_zygote.hpp"

static void test_targets() {
    using namespace native_zygote;
    const std::vector<std::string> service{std::string(program), "--name", "zygote_next",
                                           "--species", "android-native-app"};
    auto trailing = service;
    trailing.insert(trailing.end(), {"--log-level", "INFO", "--arg-buf-padding", "..."});
    constexpr auto server = "u:r:zygote_next:s0";
    constexpr auto child = "u:r:native_app_zygote:s0:c1,c2";
    constexpr auto app = "u:r:isolated_app:s0";
    assert(server_args(trailing, server));
    assert(classify(1, service, server, false) == Role::Server);
    assert(classify(1, trailing, server, false) == Role::Server);
    assert(classify(1, {"zygote_next"}, server, false) == Role::Server);
    assert(classify(2, service, server, false) == Role::Other);
    assert(classify(1, service, app, false) == Role::Other);
    assert(classify(1, service, "", false) == Role::Other);
    assert(!server_args({}, server));
    for (auto name : {"zygote_next", "/other/zygote_next", "system_server", "webview_zygote"}) {
        auto other = service;
        other.front() = name;
        assert(!server_args(other, server));
    }
    for (size_t i = 1; i < service.size(); ++i) {
        auto other = service;
        other[i] = "other";
        assert(!server_args(other, server));
        other.insert(other.end(), {"--log-level", "INFO", "--arg-buf-padding", "..."});
        assert(!server_args(other, server));
    }
    auto wrong = service;
    wrong.back() = "other";
    assert(classify(1, wrong, server, false) == Role::Other);
    wrong.pop_back();
    assert(classify(1, wrong, server, false) == Role::Other);

    assert(classify(2, {"test_zygote_native"}, child, true) == Role::Child);
    assert(classify(2, service, child, true) == Role::Child);
    assert(classify(1, {"test_zygote_native"}, child, false) == Role::Child);
    assert(classify(2, {"test_zygote_native"}, child, false) == Role::Other);
    assert(classify(2, {"test_zygote_native"}, app, true) == Role::Other);
    assert(classify(1, {"zygote_next"}, app, false) == Role::Other);
    assert(classify(1, {"webview_zygote"}, server, false) == Role::Other);
    assert(classify(1, {"system_server"}, server, false) == Role::Other);
}

static void test_eligibility() {
    auto allowed = [](const std::string &text) {
        std::istringstream status(text);
        return native_zygote::eligible(status, 1ULL << 21);
    };
    const std::string admin = "CapEff:\t0000000000200000\n";
    assert(allowed(admin + "Threads: 1\nSeccomp: 0\n"));
    assert(!allowed(admin + "Threads: 2\nSeccomp: 0\n"));
    assert(!allowed(admin + "Threads: 1\nSeccomp: 2\n"));
    assert(!allowed(admin + "Threads: 1\n"));
    assert(!allowed("Threads: 1\nSeccomp: 0\nCapEff: 0000\n"));
    assert(!allowed(""));
}

static void test_propagation() {
    auto valid = [](const std::string &text) {
        std::istringstream mounts(text);
        return private_mount_tree(mounts);
    };
    const std::string root = "10 1 0:1 / / ro,relatime - ext4 root ro\n";
    const std::string sub = "11 10 0:2 / /data rw,nosuid";
    const std::string tail = " - tmpfs tmpfs rw\n";
    assert(valid(root + sub + tail));
    // A private tree can contain a copy of a host bind mount. This check
    // establishes propagation safety only, regardless of mount ID order.
    const std::string bind = "7 11 0:2 /host/files /data/files rw";
    assert(valid(root + sub + tail + bind + tail));
    assert(!valid(root + sub + tail + bind + " shared:4" + tail));
    assert(!valid(root + sub + " master:3" + tail + bind + tail));
    assert(!valid("10 1 0:1 / / ro shared:2 - ext4 root ro\n" + sub + tail));
    std::istringstream failed(root);
    failed.setstate(std::ios::badbit);
    assert(!private_mount_tree(failed));
    assert(!valid(""));
    assert(!valid(sub + tail));
    assert(!valid(root + "broken\n"));
    assert(!valid(root + sub + " - tmpfs tmpfs rw"));
    for (auto tag : {" shared:2", " master:1", " propagate_from:1", " unbindable", " future:1"}) {
        assert(!valid(root + sub + tag + tail));
        assert(!private_mount_options(std::string("rw") + tag));
    }
    assert(!private_mount_options(""));
    assert(!private_mount_options("read-write"));
}

static void test_detach_selection() {
    const std::string base = "10 1 0:1 / / ro,relatime - ext4 root ro\n"
                             "11 10 0:2 / /data rw,nosuid - tmpfs tmpfs rw\n"
                             "12 11 0:3 /adb/modules/pkg/file /vendor/etc/file rw - f2fs /dev/block/dm-1 rw\n"
                             "13 11 0:4 / /data/adb/modules rw - ext4 /dev/block/loop7 rw\n"
                             "14 11 0:5 /other /data/adb/modules/other rw - ext4 /dev/block/loop7 rw\n"
                             "15 11 0:6 /adb/modules/other /system/etc/other rw - f2fs /dev/block/dm-1 rw\n"
                             "16 11 0:7 / /system rw - ext4 /dev/block/dm-2 rw\n";
    std::istringstream stream(base);
    std::vector<mount_record> records;
    assert(parse_mountinfo(stream, records));
    auto targets = mounts_to_detach(records);
    assert(targets.size() == 4);
    for (size_t i = 1; i < targets.size(); ++i) {
        assert(targets[i - 1].id > targets[i].id);
    }
    assert(targets.front().id == 15);
    assert(targets.back().id == 12);
}

static void test_detach_safety() {
    auto parse = [](const std::string &text) {
        std::istringstream stream(text);
        std::vector<mount_record> records;
        assert(parse_mountinfo(stream, records));
        return records;
    };
    const std::string base = "10 1 0:1 / / ro,relatime - ext4 root ro\n"
                             "11 10 0:2 / /data rw,nosuid - tmpfs tmpfs rw\n";

    // Similar prefixes that are not component-boundary module paths.
    auto unrelated = parse(base +
                           "12 11 0:3 /other /data/adb/modules_backup rw - ext4 /dev/block/dm-2 rw\n"
                           "13 11 0:4 /adb/modules_other /vendor/etc/x rw - f2fs /dev/block/dm-1 rw\n");
    assert(mounts_to_detach(unrelated, "KSU").empty());
    assert(!has_detach_mount(unrelated, "KSU"));

    // Only the active root-manager marker applies.
    auto source = parse(base + "12 11 0:3 / /system/x rw - f2fs KSU rw\n");
    assert(mounts_to_detach(source, "KSU").size() == 1);
    assert(mounts_to_detach(source, "magisk").empty());
    assert(has_detach_mount(source, "KSU"));

    // A selected mount that contains an unrelated child must not be detached.
    auto nested = parse(base + "12 11 0:3 /adb/modules/pkg /vendor/etc/pkg rw - f2fs /dev/block/dm-1 rw\n"
                              "13 12 0:4 / /vendor/etc/pkg/keep rw - ext4 /dev/block/dm-2 rw\n");
    assert(has_detach_mount(nested, "KSU"));
    assert(mounts_to_detach(nested, "KSU").empty());

    // Resource overlay targets are preserved.
    auto product = parse(base + "12 11 0:3 /adb/modules/pkg /product rw - f2fs /dev/block/dm-1 rw\n");
    assert(mounts_to_detach(product, "KSU").empty());

    // Greater depth detaches before its selected parent regardless of mount ID.
    auto depth = parse("10 1 0:1 / / ro - ext4 root ro\n"
                       "11 10 0:2 / /data rw - tmpfs tmpfs rw\n"
                       "12 11 0:3 /adb/modules/parent /vendor/etc/parent rw - f2fs /dev/block/dm-1 rw\n"
                       "13 12 0:4 /adb/modules/child /vendor/etc/parent/child rw - f2fs /dev/block/dm-1 rw\n");
    auto targets = mounts_to_detach(depth, "KSU");
    assert(targets.size() == 2);
    assert(targets.front().id == 13);
    assert(targets.back().id == 12);
}

static void test_rearm() {
    using enum RearmResult;
    static_assert(static_cast<int>(NeedsRestart) == 5);
    assert(combine_rearm(NoZygote, NativeIsolated) == NativeIsolated);
    assert(combine_rearm(NoZygote, NoZygote) == NoZygote);
    for (auto art : {Injected, AlreadyHooked, Injecting}) {
        assert(combine_rearm(art, NoZygote) == art);
        assert(combine_rearm(art, NativeIsolated) == art);
        assert(combine_rearm(art, NativeIncomplete) == NativeIncomplete);
    }
    assert(combine_rearm(NeedsRestart, NativeIncomplete) == NeedsRestart);
    assert(combine_rearm(Failed, NativeIncomplete) == Failed);
}

int main() {
    test_targets();
    test_eligibility();
    test_propagation();
    test_detach_selection();
    test_detach_safety();
    test_rearm();
}
