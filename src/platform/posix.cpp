#ifndef _WIN32
#include "sandbox/sandbox.hpp"
#include "../internal.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <limits>
#include <string>
#include <vector>

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

namespace sandbox::detail {
namespace {
class Fd {
  public:
    explicit Fd(int fd = -1) : fd_(fd) {}
    ~Fd() {
        reset();
    }
    Fd(const Fd &) = delete;
    Fd &operator=(const Fd &) = delete;
    Fd(Fd &&other) noexcept : fd_(other.release()) {}
    Fd &operator=(Fd &&other) noexcept {
        if (this != &other)
            reset(other.release());
        return *this;
    }
    int get() const {
        return fd_;
    }
    int release() {
        int value = fd_;
        fd_ = -1;
        return value;
    }
    void reset(int value = -1) {
        if (fd_ >= 0)
            close(fd_);
        fd_ = value;
    }

  private:
    int fd_;
};
void check(bool condition, const std::string &message) {
    if (!condition)
        throw Error(message + ": " + std::strerror(errno));
}
void nonblock(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    check(flags >= 0, "fcntl F_GETFL");
    check(fcntl(fd, F_SETFL, flags | O_NONBLOCK) >= 0, "fcntl O_NONBLOCK");
}
void cloexec(int fd) {
    int flags = fcntl(fd, F_GETFD, 0);
    check(flags >= 0, "fcntl F_GETFD");
    check(fcntl(fd, F_SETFD, flags | FD_CLOEXEC) >= 0, "fcntl FD_CLOEXEC");
}
std::array<Fd, 2> make_pipe() {
    int fds[2];
    check(pipe(fds) == 0, "pipe");
    std::array<Fd, 2> result{Fd(fds[0]), Fd(fds[1])};
    cloexec(fds[0]);
    cloexec(fds[1]);
    return result;
}
bool under(const std::filesystem::path &value, const std::filesystem::path &root) {
    auto a = value.begin();
    auto b = root.begin();
    while (b != root.end()) {
        if (a == value.end() || *a != *b)
            return false;
        ++a;
        ++b;
    }
    return true;
}
std::uint64_t milliseconds(const timeval &value) {
    return static_cast<std::uint64_t>(value.tv_sec) * 1000 + static_cast<std::uint64_t>(value.tv_usec) / 1000;
}
void set_limit(int which, rlim_t value, rlim_t hard = 0) {
    struct rlimit limit{};
    limit.rlim_cur = value;
    limit.rlim_max = hard ? hard : value;
    if (setrlimit(which, &limit) != 0)
        _exit(125);
}
void kill_group(pid_t pid) {
    if (pid > 0) {
        kill(-pid, SIGKILL);
        kill(pid, SIGKILL);
    }
}
void set_reason(RunResult &result, Reason reason) {
    if (result.reason == Reason::Exit)
        result.reason = reason;
}
} // namespace

std::string validate_command_path(const std::string &command, const std::vector<std::string> &roots,
                                  bool linux_development) {
    if (!linux_development)
        throw Error("invalid backend");
    if (command.empty() || command.find('\0') != std::string::npos)
        throw Error("invalid command path");
    std::filesystem::path input(command);
    for (const auto &component : input)
        if (component == "..")
            throw Error("path traversal is not allowed");
    std::vector<std::filesystem::path> candidates;
    if (input.is_absolute())
        candidates.push_back(input);
    else if (input.has_parent_path())
        throw Error("relative paths with directories are not allowed; use an absolute path");
    else
        for (const auto &root : roots)
            candidates.push_back(std::filesystem::path(root) / input);
    for (const auto &candidate : candidates) {
        std::error_code ec;
        auto canonical = std::filesystem::canonical(candidate, ec);
        if (ec || !std::filesystem::is_regular_file(canonical, ec))
            continue;
        for (const auto &root : roots) {
            auto canonical_root = std::filesystem::canonical(root, ec);
            if (ec)
                continue;
            if (under(canonical, canonical_root) && access(canonical.c_str(), X_OK) == 0)
                return canonical.string();
        }
    }
    throw Error("executable does not exist, is not executable, or is outside allowed roots");
}

void prepare_run_directory(const std::filesystem::path &root, const std::string &, bool) {
    if (!is_valid_run_id(path_string(root.filename())))
        throw Error("invalid run directory");
    std::error_code ec;
    auto status = std::filesystem::symlink_status(root, ec);
    if (std::filesystem::exists(status))
        throw Error("run directory already exists");
    if (!std::filesystem::create_directories(root, ec))
        throw Error("cannot create run directory: " + ec.message());
    if (chmod(root.c_str(), 0700) != 0) {
        cleanup_run_directory(root);
        throw Error("cannot secure run directory");
    }
    for (const auto *sub : {"work", "tmp", "out"}) {
        auto dir = root / sub;
        std::filesystem::create_directory(dir, ec);
        if (ec || chmod(dir.c_str(), 0700) != 0) {
            cleanup_run_directory(root);
            throw Error("cannot create run subdirectory");
        }
    }
}

RunResult launch_posix(const LaunchContext &context) {
    RunResult result;
    result.run_id = context.run_id;
    result.profile = context.profile.name;
    result.reason = Reason::Exit;
    result.stdout_stream.ref = "runs/" + context.run_id + "/stdout.txt";
    result.stderr_stream.ref = "runs/" + context.run_id + "/stderr.txt";
    auto started = Clock::now();
    auto input = make_pipe();
    auto output = make_pipe();
    auto errors = make_pipe();
    pid_t pid = fork();
    check(pid >= 0, "fork");
    if (pid == 0) {
        if (setpgid(0, 0) != 0)
            _exit(125);
        if (dup2(input[0].get(), STDIN_FILENO) < 0 || dup2(output[1].get(), STDOUT_FILENO) < 0 ||
            dup2(errors[1].get(), STDERR_FILENO) < 0)
            _exit(125);
        if (chdir((context.run_root / "work").c_str()) != 0)
            _exit(125);
        set_limit(RLIMIT_AS, static_cast<rlim_t>(context.profile.process_memory));
        auto cpu_seconds = static_cast<rlim_t>(std::max<std::uint64_t>(1, (context.profile.cpu_ms + 999) / 1000));
        set_limit(RLIMIT_CPU, cpu_seconds, cpu_seconds + 1);
        set_limit(RLIMIT_CORE, 0);
        std::vector<std::string> arguments = context.arguments;
        std::vector<char *> argv;
        argv.push_back(const_cast<char *>(context.command.c_str()));
        for (auto &arg : arguments)
            argv.push_back(arg.data());
        argv.push_back(nullptr);
        std::string home = "HOME=" + (context.run_root / "work").string();
        std::string tmp = "TMPDIR=" + (context.run_root / "tmp").string();
        std::string id = "SANDBOX_RUN_ID=" + context.run_id;
        std::vector<char *> env{const_cast<char *>("PATH=/usr/local/bin:/usr/bin:/bin"),
                                const_cast<char *>("LANG=C.UTF-8"),
                                home.data(),
                                tmp.data(),
                                id.data(),
                                nullptr};
        execve(context.command.c_str(), argv.data(), env.data());
        _exit(127);
    }
    input[0].reset();
    output[1].reset();
    errors[1].reset();
    nonblock(input[1].get());
    nonblock(output[0].get());
    nonblock(errors[0].get());
    std::size_t input_offset = 0;
    if (context.stdin_data.empty())
        input[1].reset();
    bool exited = false;
    bool timed_out = false;
    int status = 0;
    struct rusage usage{};
    std::uint64_t total = 0;
    auto capture = [&](int fd, StreamResult &stream) {
        char buffer[4096];
        while (true) {
            auto n = read(fd, buffer, sizeof buffer);
            if (n > 0) {
                auto remaining = context.profile.output_bytes > total ? context.profile.output_bytes - total : 0;
                auto take = std::min<std::uint64_t>(static_cast<std::uint64_t>(n), remaining);
                if (take)
                    stream.data.append(buffer, static_cast<std::size_t>(take));
                if (static_cast<std::uint64_t>(n) > remaining) {
                    stream.truncated = true;
                    set_reason(result, Reason::OutputLimit);
                }
                stream.bytes += take;
                total += take;
                if (result.reason == Reason::OutputLimit)
                    return;
            } else if (n == 0)
                return;
            else if (errno == EINTR)
                continue;
            else if (errno == EAGAIN || errno == EWOULDBLOCK)
                return;
            else
                throw Error("reading output: " + std::string(std::strerror(errno)));
        }
    };
    auto remaining_ms = [&]() -> int {
        auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - started).count();
        if (elapsed >= static_cast<long long>(context.profile.timeout_ms))
            return 0;
        return static_cast<int>(std::min<long long>(100, static_cast<long long>(context.profile.timeout_ms) - elapsed));
    };
    while (true) {
        if (context.cancelled && context.cancelled->load()) {
            set_reason(result, Reason::Cancelled);
            break;
        }
        if (remaining_ms() == 0) {
            set_reason(result, Reason::Timeout);
            timed_out = true;
            break;
        }
        if (!exited) {
            pid_t waited = wait4(pid, &status, WNOHANG, &usage);
            if (waited == pid)
                exited = true;
            else if (waited < 0 && errno != EINTR)
                throw Error("wait4 failed");
        }
        if (exited) {
            if (output[0].get() >= 0)
                capture(output[0].get(), result.stdout_stream);
            if (errors[0].get() >= 0)
                capture(errors[0].get(), result.stderr_stream);
            if (result.reason == Reason::OutputLimit)
                break;
            if (output[0].get() >= 0)
                output[0].reset();
            if (errors[0].get() >= 0)
                errors[0].reset();
            break;
        }
        std::array<pollfd, 3> fds{
            {{output[0].get(), POLLIN, 0}, {errors[0].get(), POLLIN, 0}, {input[1].get(), POLLOUT, 0}}};
        int ready = poll(fds.data(), fds.size(), remaining_ms());
        if (ready < 0) {
            if (errno == EINTR)
                continue;
            throw Error("poll failed");
        }
        if (fds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
            capture(output[0].get(), result.stdout_stream);
            if (fds[0].revents & POLLHUP)
                output[0].reset();
        }
        if (fds[1].revents & (POLLIN | POLLHUP | POLLERR)) {
            capture(errors[0].get(), result.stderr_stream);
            if (fds[1].revents & POLLHUP)
                errors[0].reset();
        }
        if (result.reason == Reason::OutputLimit)
            break;
        if (fds[2].revents & (POLLOUT | POLLHUP | POLLERR)) {
            if (input[1].get() >= 0) {
                auto n = write(input[1].get(), context.stdin_data.data() + input_offset,
                               context.stdin_data.size() - input_offset);
                if (n > 0)
                    input_offset += static_cast<std::size_t>(n);
                else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
                    input[1].reset();
                if (input_offset == context.stdin_data.size())
                    input[1].reset();
            }
        }
    }
    if (result.reason != Reason::Exit || !exited) {
        kill_group(pid);
        if (!exited) {
            while (wait4(pid, &status, 0, &usage) < 0 && errno == EINTR) {
            }
            exited = true;
        }
    } else {
        kill_group(pid);
    }
    if (exited && WIFEXITED(status)) {
        result.exit_code = static_cast<std::uint64_t>(WEXITSTATUS(status));
        if (result.exit_code == 127 && result.reason == Reason::Exit)
            result.reason = Reason::InternalError;
    } else if (exited && WIFSIGNALED(status)) {
        int sig = WTERMSIG(status);
        result.exit_code = static_cast<std::uint64_t>(128 + sig);
        if (result.reason == Reason::Exit) {
            auto cpu_used = milliseconds(usage.ru_utime) + milliseconds(usage.ru_stime);
            auto cpu_soft = std::max<std::uint64_t>(1, (context.profile.cpu_ms + 999) / 1000) * 1000;
            result.reason = sig == SIGXCPU || (sig == SIGKILL && !timed_out && cpu_used >= cpu_soft) ? Reason::CpuLimit
                                                                                                     : Reason::Crash;
        }
    }
    if (result.reason == Reason::Exit && result.exit_code == 125) {
        result.reason = Reason::InternalError;
        result.error = "child setup failed";
    }
    result.metrics.wall_ms = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - started).count());
    result.metrics.user_ms = milliseconds(usage.ru_utime);
    result.metrics.kernel_ms = milliseconds(usage.ru_stime);
    result.metrics.peak_process_bytes = static_cast<std::uint64_t>(usage.ru_maxrss) * 1024;
    result.metrics.peak_job_bytes = result.metrics.peak_process_bytes;
    result.metrics.processes = 1;
    if (result.reason == Reason::CpuLimit)
        result.warnings.push_back("Linux CPU limit uses RLIMIT_CPU (rounded to seconds)");
    return result;
}

} // namespace sandbox::detail

namespace sandbox {
int service_main(int, char **) {
    return 2;
}
} // namespace sandbox
#endif
