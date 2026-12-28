#pragma once

#include <algorithm>
#include <istream>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

struct mount_record {
    unsigned int id;
    unsigned int parent;
    std::string root;
    std::string target;
    std::string options;
    std::string source;
};

// The options word and everything up to mountinfo's " - " separator. Refuse
// shared, slave, unbindable and unknown optional fields on ANY submount.
inline bool private_mount_options(std::string_view options) {
    return options.find_first_of(" \t\r\n") == std::string_view::npos &&
           (options == "rw" || options == "ro" || options.starts_with("rw,") ||
            options.starts_with("ro,"));
}

// Parse one strict mountinfo snapshot: every line must be complete and carry no
// optional propagation fields between the options word and the " - " separator.
inline bool parse_mountinfo(std::istream &mounts, std::vector<mount_record> &records) {
    records.clear();
    std::string line;
    while (std::getline(mounts, line)) {
        if (mounts.eof()) return false;  // Truncated final record.
        const auto separator = line.find(" - ");
        if (separator == std::string::npos) return false;

        std::istringstream left(line.substr(0, separator));
        mount_record record{};
        unsigned int major_id = 0, minor_id = 0;
        char colon = 0;
        std::string extra;
        if (!(left >> record.id >> record.parent >> major_id >> colon >> minor_id >> record.root >>
              record.target >> record.options) ||
            colon != ':' || (left >> extra)) {
            return false;
        }

        std::istringstream right(line.substr(separator + 3));
        std::string type, fs_options;
        if (!(right >> type >> record.source >> fs_options)) return false;
        records.push_back(std::move(record));
    }
    return mounts.eof() && !mounts.bad();
}

// A short or unreadable mountinfo snapshot cannot establish isolation.
inline bool private_mount_tree(std::istream &mounts) {
    std::vector<mount_record> records;
    if (!parse_mountinfo(mounts, records) || records.empty()) return false;
    bool root = false;
    for (const auto &record : records) {
        if (!private_mount_options(record.options)) return false;
        if (record.target == "/") root = true;
    }
    return root;
}

inline bool path_prefix(std::string_view path, std::string_view prefix) {
    return path == prefix ||
           (path.size() > prefix.size() && path.starts_with(prefix) && path[prefix.size()] == '/');
}

inline std::string find_ksu_module_source(const std::vector<mount_record> &records) {
    for (const auto &record : records) {
        if (record.target == "/data/adb/modules" && record.source.starts_with("/dev/block/loop")) {
            return record.source;
        }
    }
    return {};
}

inline bool should_detach_mount(const mount_record &record, std::string_view root_source,
                                std::string_view ksu_module_source) {
    return path_prefix(record.root, "/adb/modules") ||
           path_prefix(record.target, "/data/adb/modules") ||
           (!root_source.empty() && record.source == root_source) ||
           (!ksu_module_source.empty() && record.source == ksu_module_source);
}

inline bool has_detach_mount(const std::vector<mount_record> &records,
                             std::string_view root_source) {
    const auto ksu_module_source = find_ksu_module_source(records);
    for (const auto &record : records) {
        if (should_detach_mount(record, root_source, ksu_module_source)) return true;
    }
    return false;
}

// Match the existing clean-namespace policy, ordered so deeper mounts detach first.
inline std::vector<mount_record> mounts_to_detach(const std::vector<mount_record> &records,
                                                  std::string_view root_source = {}) {
    const auto ksu_module_source = find_ksu_module_source(records);
    std::unordered_map<unsigned int, const mount_record *> by_id;
    std::unordered_map<std::string, int> target_counts;
    std::vector<const mount_record *> candidates;

    for (const auto &record : records) {
        if (!by_id.emplace(record.id, &record).second) return {};
        target_counts[record.target]++;
        if (should_detach_mount(record, root_source, ksu_module_source)) {
            candidates.push_back(&record);
        }
    }
    if (candidates.empty()) return {};

    std::unordered_set<unsigned int> selected;
    for (const auto *record : candidates) {
        // Never detach a resource overlay the running environment depends on.
        if (path_prefix(record->target, "/product") &&
            !path_prefix(record->target, "/product/bin") &&
            (root_source == "magisk" || record->target == "/product")) {
            return {};
        }
        // Detaching a covered path could remove an unrelated upper mount.
        if (target_counts[record->target] != 1) return {};
        selected.insert(record->id);
    }

    // MNT_DETACH removes a subtree. Refuse if a selected mount has a child
    // that is not also selected.
    for (const auto &record : records) {
        if (selected.count(record.id)) continue;
        unsigned int parent = record.parent;
        for (size_t guard = 0; parent != 0 && guard <= records.size(); ++guard) {
            if (selected.count(parent)) return {};
            auto it = by_id.find(parent);
            if (it == by_id.end()) break;
            parent = it->second->parent;
        }
    }

    std::vector<std::pair<size_t, const mount_record *>> ordered;
    for (const auto *record : candidates) {
        size_t depth = 0;
        unsigned int parent = record->parent;
        for (size_t guard = 0; parent != 0 && guard <= records.size(); ++guard) {
            auto it = by_id.find(parent);
            if (it == by_id.end()) break;
            ++depth;
            parent = it->second->parent;
        }
        ordered.emplace_back(depth, record);
    }
    std::sort(ordered.begin(), ordered.end(), [](const auto &a, const auto &b) {
        if (a.first != b.first) return a.first > b.first;
        return a.second->id > b.second->id;
    });

    std::vector<mount_record> targets;
    for (const auto &entry : ordered) targets.push_back(*entry.second);
    return targets;
}
