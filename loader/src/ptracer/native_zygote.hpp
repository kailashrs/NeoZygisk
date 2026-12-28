#pragma once

#include <sys/types.h>

#include <cstdio>
#include <istream>
#include <string>
#include <string_view>
#include <vector>

namespace native_zygote {

inline constexpr std::string_view program = "/system/bin/zygote_next";

enum class Role { Other, Server, Child };

// init starts this species with a full argv. Only accept a rewritten name
// in a zygote domain, since orphaned apps also have init as their parent.
// Later options such as --log-level and padding follow the species arguments.
inline bool server_args(const std::vector<std::string> &args, std::string_view context) {
    if (args.size() == 1) {
        return args.front() == "zygote_next" &&
               (context.starts_with("u:r:zygote_next:") || context.starts_with("u:r:zygote:"));
    }
    if (args.size() < 5 || args.front() != program) return false;
    return args[1] == "--name" && args[2] == "zygote_next" && args[3] == "--species" &&
           args[4] == "android-native-app";
}

// /proc/comm truncates long names. Use the child's SELinux domain and
// verified server parentage, with the full name for an orphaned child.
inline Role classify(pid_t parent, const std::vector<std::string> &args, std::string_view context,
                     bool parent_is_server) {
    if (context.starts_with("u:r:native_app_zygote:")) {
        if (parent > 1 && parent_is_server) return Role::Child;
        if (parent == 1 && !args.empty() && args.front().ends_with("_zygote_native")) {
            return Role::Child;
        }
        return Role::Other;
    }
    if (parent == 1 && !context.empty() && !context.starts_with("u:r:isolated_app:") &&
        server_args(args, context)) {
        return Role::Server;
    }
    return Role::Other;
}

// All three fields must be readable. Never split a thread group or assume
// the syscall is allowed by a filter whose policy we cannot inspect.
inline bool eligible(std::istream &status, unsigned long long admin_mask) {
    int threads = -1, seccomp = -1;
    unsigned long long capabilities = 0;
    std::string line;
    while (std::getline(status, line)) {
        if (line.starts_with("Threads:")) std::sscanf(line.c_str(), "Threads: %d", &threads);
        if (line.starts_with("Seccomp:")) std::sscanf(line.c_str(), "Seccomp: %d", &seccomp);
        if (line.starts_with("CapEff:")) std::sscanf(line.c_str(), "CapEff: %llx", &capabilities);
    }
    return status.eof() && !status.bad() && threads == 1 && seccomp == 0 &&
           (capabilities & admin_mask);
}

struct MountTarget {
    unsigned int id;
    std::string path;
};

Role identify(pid_t pid);
bool present();
bool isolated(pid_t pid);
std::vector<MountTarget> detach_targets(pid_t pid);
bool can_unshare(pid_t pid);
bool isolate(pid_t pid, bool at_exec);

}  // namespace native_zygote
