#include "native_zygote.hpp"

#include <elf.h>
#include <linux/capability.h>
#include <sys/stat.h>
#include <unistd.h>

#include <csignal>
#include <fstream>

#include "mount_privacy.hpp"
#include "utils.hpp"

namespace native_zygote {

static std::string proc(pid_t pid, const char *file) {
    return "/proc/" + std::to_string(pid) + "/" + file;
}

static bool matching_abi(pid_t pid) {
    unsigned char ident[EI_NIDENT]{};
    std::ifstream exe(proc(pid, "exe"), std::ios::binary);
    return exe.read(reinterpret_cast<char *>(ident), sizeof(ident)) &&
           std::string_view(reinterpret_cast<char *>(ident), SELFMAG) == ELFMAG &&
           ident[EI_CLASS] == (sizeof(void *) == 8 ? ELFCLASS64 : ELFCLASS32);
}

static std::string domain(pid_t pid) {
    std::ifstream attr(proc(pid, "attr/current"));
    std::string context;
    if (!std::getline(attr, context, '\0')) return {};
    return context;
}

Role identify(pid_t pid) {
    if (pid <= 1 || get_program(pid) != program || !matching_abi(pid)) return Role::Other;
    const auto parent = get_ppid(pid);
    const auto context = domain(pid);
    const bool parent_is_server =
        parent > 1 && context.starts_with("u:r:native_app_zygote:") &&
        get_program(parent) == program && get_ppid(parent) == 1 &&
        classify(1, read_cmdline(parent), domain(parent), false) == Role::Server;
    return classify(parent, read_cmdline(pid), context, parent_is_server);
}

bool present() {
    for (auto pid : find_processes_by_exe(program)) {
        if (identify(pid) != Role::Other) return true;
    }
    return false;
}

// Never split the mount view of a live thread group or try a privileged
// operation in a sandbox. Recheck these fields with the leader stopped.
bool can_unshare(pid_t pid) {
    std::ifstream status(proc(pid, "status"));
    return eligible(status, 1ULL << CAP_SYS_ADMIN);
}

static std::string active_root_source() {
    if (access("/data/adb/ksu", F_OK) == 0) return "KSU";
    if (access("/data/adb/ap", F_OK) == 0) return "APatch";
    if (access("/data/adb/magisk", F_OK) == 0) return "magisk";
    return {};
}

bool isolated(pid_t pid) {
    struct stat current{}, init{};
    if (stat(proc(pid, "ns/mnt").c_str(), &current) || stat("/proc/1/ns/mnt", &init) ||
        (current.st_dev == init.st_dev && current.st_ino == init.st_ino)) {
        return false;
    }

    std::ifstream mounts(proc(pid, "mountinfo"));
    std::vector<mount_record> records;
    if (!parse_mountinfo(mounts, records) || records.empty()) return false;
    bool root = false;
    for (const auto &record : records) {
        if (!private_mount_options(record.options)) return false;
        if (record.target == "/") root = true;
    }
    return root && !has_detach_mount(records, active_root_source());
}

std::vector<MountTarget> detach_targets(pid_t pid) {
    std::ifstream mounts(proc(pid, "mountinfo"));
    std::vector<mount_record> records;
    if (!parse_mountinfo(mounts, records)) return {};
    std::vector<MountTarget> targets;
    for (const auto &record : mounts_to_detach(records, active_root_source())) {
        targets.push_back({record.id, record.target});
    }
    return targets;
}

}  // namespace native_zygote
