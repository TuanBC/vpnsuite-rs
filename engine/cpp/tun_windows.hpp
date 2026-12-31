// The tun device, privileges and process settings on Windows. tun_linux.hpp offers
// the same names; main.cpp uses nothing else of either.
//
// The device is a Wintun adapter, driven through the official wintun.dll. The core
// has its own Wintun code, but that also sets addresses, routes, DNS and firewall
// filters. So the core is built with OPENVPN_EXTERNAL_TUN_FACTORY and gets its tun
// client from here.
//
// Privileges: Windows lets only a process with full rights create an adapter. That
// is a second instance of this program ("--adapter"), which never sees any data. The
// one that does is started as "Local Service", with the daemon's rights lent to its
// first thread only, which it needs to open the adapter. drop_privileges() ends that
// loan and gives up what is left, before any input is read.
#pragma once

#include "protocol.hpp"

#include <openvpn/tun/client/tunbase.hpp>
#include <openvpn/tun/client/tunprop.hpp>
#include <openvpn/tun/extern/config.hpp>

#include <charconv>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <system_error>
#include <vector>

#include <fcntl.h>
#include <io.h>
#include <sddl.h>
#include <windows.h>

namespace platform {

constexpr char USAGE[] = "DEV PIPE | DEV --keep-administrator | --adapter DEV | --install-driver | --remove-driver";
// For tests by hand, outside of the service. The daemon never says it there. The
// engine then makes the adapter itself.
constexpr char KEEP_ADMINISTRATOR[] = "--keep-administrator";
// What "--adapter" says once the adapter exists. Anything else is an error message.
constexpr char READY[] = "ready";

inline bool keeps_administrator(char *argv[])
{
    return std::strcmp(argv[2], KEEP_ADMINISTRATOR) == 0;
}

// PIPE is the number of an inherited handle, on which "--adapter" reports.
inline HANDLE pipe_argument(const char *text)
{
    std::uintptr_t number = 0;
    const char *end = text + std::strlen(text);
    const auto result = std::from_chars(text, end, number);
    return result.ec == std::errc() && result.ptr == end ? reinterpret_cast<HANDLE>(number) : nullptr;
}

inline bool valid_arguments(int argc, char *argv[])
{
    return argc == 3 && (keeps_administrator(argv) || pipe_argument(argv[2]));
}

// Must be called with GetLastError() still intact.
[[noreturn]] inline void fail(const std::string &what)
{
    throw std::system_error(static_cast<int>(::GetLastError()), std::system_category(), what);
}

inline void set_up_process()
{
    // Libraries come from the system directory only, never from the current one.
    if (!::SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32))
        fail("cannot restrict library loading");
    ::SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX); // nobody sees a dialog
    // One line is one message, with nothing translated.
    ::_setmode(::_fileno(stdin), _O_BINARY);
    ::_setmode(::_fileno(stdout), _O_BINARY);
}

// wintun.dll, whose functions are declared as in its wintun.h (version 0.14).
class Wintun
{
  public:
    using Adapter = void *;
    using Session = void *;

    Adapter(WINAPI *create)(LPCWSTR name, LPCWSTR kind, const GUID *id);
    Adapter(WINAPI *open_existing)(LPCWSTR name);
    void(WINAPI *close)(Adapter);
    Session(WINAPI *start)(Adapter, DWORD capacity);
    HANDLE(WINAPI *read_event)(Session);
    BYTE *(WINAPI *receive)(Session, DWORD *size);
    void(WINAPI *release)(Session, const BYTE *packet);
    BYTE *(WINAPI *allocate)(Session, DWORD size);
    void(WINAPI *send)(Session, const BYTE *packet);
    BOOL(WINAPI *delete_driver)();

    // Only by its full path, from the directory of this program.
    Wintun()
    {
        std::vector<wchar_t> buffer(32768);
        const DWORD length = ::GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
        if (length == 0 || length >= buffer.size())
            fail("cannot find the program's directory");
        std::wstring path(buffer.data(), length);
        path.erase(path.find_last_of(L'\\') + 1);
        path += L"wintun.dll";
        const HMODULE library = ::LoadLibraryExW(path.c_str(),
                                                 nullptr,
                                                 LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!library)
            fail("cannot load wintun.dll from the program's directory");
        get(library, "WintunCreateAdapter", create);
        get(library, "WintunOpenAdapter", open_existing);
        get(library, "WintunCloseAdapter", close);
        get(library, "WintunStartSession", start);
        get(library, "WintunGetReadWaitEvent", read_event);
        get(library, "WintunReceivePacket", receive);
        get(library, "WintunReleaseReceivePacket", release);
        get(library, "WintunAllocateSendPacket", allocate);
        get(library, "WintunSendPacket", send);
        get(library, "WintunDeleteDriver", delete_driver);
    }

    Adapter make(const std::string &name) const
    {
        // Always the same, or Windows would see a new network at every connection.
        static constexpr GUID ID = {0x2f0c6e1b, 0x7a55, 0x4e0f, {0x9c, 0x3d, 0x1b, 0x7f, 0x52, 0x86, 0xd4, 0x0e}};
        const std::wstring wide(name.begin(), name.end()); // ASCII, see checked_name()
        const Adapter adapter = create(wide.c_str(), L"VPN", &ID);
        if (!adapter)
            fail("cannot create the network adapter " + name);
        return adapter;
    }

    // One that another process has made, and keeps.
    Adapter open(const std::string &name) const
    {
        const std::wstring wide(name.begin(), name.end());
        const Adapter adapter = open_existing(wide.c_str());
        if (!adapter)
            fail("cannot open the network adapter " + name);
        return adapter;
    }

  private:
    template <typename F>
    static void get(HMODULE library, const char *name, F &function)
    {
        const FARPROC address = ::GetProcAddress(library, name);
        if (!address)
            fail(std::string("wintun.dll has no function ") + name);
        static_assert(sizeof(function) == sizeof(address));
        std::memcpy(&function, &address, sizeof(function));
    }
};

inline std::string checked_name(const char *name)
{
    const std::string text(name);
    if (text.empty() || text.size() > 100
        || text.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_ ") != std::string::npos)
        throw std::runtime_error("invalid adapter name");
    return text;
}

// Everything until the other end is closed, or the first line.
inline std::string read_line(HANDLE pipe)
{
    std::string line;
    char c = 0;
    DWORD size = 0;
    while (line.size() < 1000 && ::ReadFile(pipe, &c, 1, &size, nullptr) && size == 1 && c != '\n')
        line += c;
    return line;
}

// Make an adapter and keep it until standard input is closed. Windows also removes
// it when this process ends in any other way.
inline int keep_adapter(const char *name)
{
    try
    {
        const Wintun wintun;
        const Wintun::Adapter adapter = wintun.make(checked_name(name));
        std::cout << READY << std::endl;
        (void)read_line(::GetStdHandle(STD_INPUT_HANDLE));
        wintun.close(adapter);
        return 0;
    }
    catch (const std::exception &e)
    {
        std::cout << e.what() << std::endl;
        return 1;
    }
}

// Creating an adapter for the first time installs Wintun's signed driver. The
// installer does it once with full rights, so that later nothing is left to install.
inline bool other_command(int argc, char *argv[], int &result)
{
    if (argc == 3 && std::strcmp(argv[1], "--adapter") == 0)
    {
        result = keep_adapter(argv[2]);
        return true;
    }
    if (argc != 2)
        return false;
    const bool install = std::strcmp(argv[1], "--install-driver") == 0;
    if (!install && std::strcmp(argv[1], "--remove-driver") != 0)
        return false;
    try
    {
        const Wintun wintun;
        if (install)
            wintun.close(wintun.make("vpn-setup"));
        else if (!wintun.delete_driver())
            fail("cannot remove the driver");
        std::cout << "done\n";
        result = 0;
    }
    catch (const std::exception &e)
    {
        std::cerr << e.what() << '\n';
        result = 1;
    }
    return true;
}

struct Device
{
    // 4 MiB, a tenth of a second at 300 Mbit/s.
    static constexpr DWORD RING = 0x400000;

    std::string name;
    Wintun wintun;
    Wintun::Adapter adapter;
    // One for the whole life of the process: the adapter stays connected while the
    // core reconnects, and with it the routes stay in place.
    Wintun::Session session;
    // What the daemon has set up.
    std::string configured;

    // Needs full rights, at least lent ones.
    explicit Device(char *argv[])
        : name(checked_name(argv[1])), adapter(get_adapter(argv[2])), session(wintun.start(adapter, RING))
    {
        if (!session)
            fail("cannot use the network adapter " + name);
    }

  private:
    Wintun::Adapter get_adapter(const char *source) const
    {
        if (std::strcmp(source, KEEP_ADMINISTRATOR) == 0)
            return wintun.make(name);
        const HANDLE pipe = pipe_argument(source);
        const std::string answer = read_line(pipe);
        ::CloseHandle(pipe);
        if (answer != READY)
            throw std::runtime_error(answer.empty() ? "cannot create the network adapter " + name : answer);
        return wintun.open(name);
    }
};

// A token of this process that closes itself.
class Token
{
  public:
    explicit Token(DWORD access)
    {
        if (!::OpenProcessToken(::GetCurrentProcess(), access, &handle_))
            fail("OpenProcessToken");
    }
    Token(const Token &) = delete;
    Token &operator=(const Token &) = delete;
    ~Token()
    {
        ::CloseHandle(handle_);
    }

    std::vector<BYTE> read(TOKEN_INFORMATION_CLASS kind) const
    {
        DWORD size = 0;
        ::GetTokenInformation(handle_, kind, nullptr, 0, &size);
        std::vector<BYTE> data(size);
        if (size == 0 || !::GetTokenInformation(handle_, kind, data.data(), size, &size))
            fail("GetTokenInformation");
        return data;
    }

    HANDLE get() const
    {
        return handle_;
    }

  private:
    HANDLE handle_ = nullptr;
};

inline bool is_administrator()
{
    BYTE sid[SECURITY_MAX_SID_SIZE];
    DWORD size = sizeof(sid);
    BOOL member = FALSE;
    if (!::CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, sid, &size)
        || !::CheckTokenMembership(nullptr, sid, &member))
        fail("cannot check for administrator rights");
    return member != FALSE;
}

// Keep a flaw from starting programs or loading code of its own.
inline void restrict_process()
{
    const auto apply = [](PROCESS_MITIGATION_POLICY kind, auto policy, const char *what)
    {
        if (!::SetProcessMitigationPolicy(kind, &policy, sizeof(policy)))
            emit_log(std::string("Warning: this system does not support ") + what);
    };
    PROCESS_MITIGATION_DYNAMIC_CODE_POLICY code = {};
    code.ProhibitDynamicCode = 1;
    apply(ProcessDynamicCodePolicy, code, "a ban on dynamic code");
    PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY points = {};
    points.DisableExtensionPoints = 1;
    apply(ProcessExtensionPointDisablePolicy, points, "a ban on extension points");
    PROCESS_MITIGATION_IMAGE_LOAD_POLICY images = {};
    images.NoRemoteImages = 1;
    images.NoLowMandatoryLabelImages = 1;
    apply(ProcessImageLoadPolicy, images, "a ban on foreign libraries");
    // PROCESS_MITIGATION_CHILD_PROCESS_POLICY, which MinGW's headers lack.
    const DWORD no_children = 1;
    apply(static_cast<PROCESS_MITIGATION_POLICY>(13), no_children, "a ban on child processes");
}

// Become an ordinary process for good. Everything after this point handles data
// from the network, so a flaw there must not lead to control of the system.
inline void drop_privileges(int, char *argv[])
{
    // The daemon's rights, lent to this thread. No handle to them is left.
    if (!::RevertToSelf())
        fail("RevertToSelf");

    const Token token(TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES | TOKEN_ADJUST_DEFAULT);
    LUID traverse;
    if (!::LookupPrivilegeValueW(nullptr, L"SeChangeNotifyPrivilege", &traverse))
        fail("LookupPrivilegeValue");
    // This one everybody has; without it, opening files checks every directory above.
    const auto keep = [&traverse](const LUID &l)
    {
        return l.LowPart == traverse.LowPart && l.HighPart == traverse.HighPart;
    };
    const auto each_privilege = [&token](auto action)
    {
        std::vector<BYTE> data = token.read(TokenPrivileges);
        auto *all = reinterpret_cast<TOKEN_PRIVILEGES *>(data.data());
        for (DWORD i = 0; i < all->PrivilegeCount; ++i)
            action(all->Privileges[i]);
        return data;
    };
    std::vector<BYTE> removal = each_privilege([&keep](LUID_AND_ATTRIBUTES &p)
                                               {
        if (!keep(p.Luid))
            p.Attributes = SE_PRIVILEGE_REMOVED; });
    if (!::AdjustTokenPrivileges(token.get(), FALSE, reinterpret_cast<TOKEN_PRIVILEGES *>(removal.data()), 0, nullptr, nullptr)
        || ::GetLastError() != ERROR_SUCCESS)
        fail("AdjustTokenPrivileges");

    // Low integrity: no writing to anything of an ordinary process.
    BYTE sid[SECURITY_MAX_SID_SIZE];
    DWORD size = sizeof(sid);
    if (!::CreateWellKnownSid(WinLowLabelSid, nullptr, sid, &size))
        fail("CreateWellKnownSid");
    TOKEN_MANDATORY_LABEL label = {};
    label.Label.Attributes = SE_GROUP_INTEGRITY;
    label.Label.Sid = sid;
    if (!::SetTokenInformation(token.get(), TokenIntegrityLevel, &label, sizeof(label) + ::GetLengthSid(sid)))
        fail("cannot lower the integrity level");
    restrict_process();

    // There must be no way back.
    each_privilege([&keep](const LUID_AND_ATTRIBUTES &p)
                   {
        if (!keep(p.Luid))
            throw std::runtime_error("still has special privileges"); });
    std::vector<BYTE> user = token.read(TokenUser);
    const bool system = ::IsWellKnownSid(reinterpret_cast<TOKEN_USER *>(user.data())->User.Sid, WinLocalSystemSid) != FALSE;
    if (system || is_administrator())
    {
        if (!keeps_administrator(argv))
            throw std::runtime_error("still runs as an administrator");
        emit_log("Warning: the engine still runs as an administrator, as asked");
    }
}

// Moves packets between the core and the adapter, on the core's thread.
class TunClient : public openvpn::TunClient
{
  public:
    using Ptr = openvpn::RCPtr<TunClient>;

    TunClient(openvpn_io::io_context &io_context,
              openvpn::TunClientParent &parent,
              const openvpn::ExternalTun::Config &config,
              Acks &acks,
              Device &device)
        : parent_(parent), config_(config), acks_(acks), device_(device), readable_(io_context),
          state_(new openvpn::TunProp::State())
    {
    }

    void tun_start(const openvpn::OptionList &options,
                   openvpn::TransportClient &transport,
                   openvpn::CryptoDCSettings &) override
    {
        try
        {
            halt_ = false;
            parent_.tun_pre_tun_config();
            openvpn::TunBuilderCapture::Ptr capture(new openvpn::TunBuilderCapture());
            openvpn::TunProp::configure_builder(capture.get(),
                                                state_.get(),
                                                config_.stats.get(),
                                                transport.server_endpoint_addr(),
                                                config_.tun_prop,
                                                options,
                                                nullptr,
                                                false);
            // After a reconnect the settings are usually the same, and in place.
            const std::string text = capture->to_string();
            if (text != device_.configured)
            {
                device_.configured.clear();
                if (!request_tunnel(acks_, device_.name, *capture))
                {
                    parent_.tun_error(openvpn::Error::TUN_IFACE_CREATE, "the daemon could not set up the tunnel");
                    return;
                }
                device_.configured = text;
            }

            // The library owns its event, and asio closes the handle it gets.
            HANDLE event = nullptr;
            if (!::DuplicateHandle(::GetCurrentProcess(),
                                   device_.wintun.read_event(device_.session),
                                   ::GetCurrentProcess(),
                                   &event,
                                   0,
                                   FALSE,
                                   DUPLICATE_SAME_ACCESS))
                fail("DuplicateHandle");
            readable_.close();
            readable_.assign(event);
            openvpn_io::post(readable_.get_executor(), [self = Ptr(this)]
                             { self->read(); });
            parent_.tun_connected();
        }
        catch (const std::exception &e)
        {
            stop();
            parent_.tun_error(openvpn::Error::TUN_SETUP_FAILED, e.what());
        }
    }

    void stop() override
    {
        halt_ = true;
        openvpn_io::error_code ignored;
        readable_.cancel(ignored);
    }

    void set_disconnect() override
    {
    }

    bool tun_send(openvpn::BufferAllocated &buffer) override
    {
        if (halt_ || buffer.empty() || buffer.size() > 0xFFFF)
            return false;
        BYTE *packet = device_.wintun.allocate(device_.session, static_cast<DWORD>(buffer.size()));
        if (!packet)
        {
            // Full: Windows does not keep up. Dropping is what a network does.
            count(openvpn::Error::TUN_WRITE_ERROR);
            return false;
        }
        std::memcpy(packet, buffer.c_data(), buffer.size());
        device_.wintun.send(device_.session, packet);
        config_.stats->inc_stat(openvpn::SessionStats::TUN_BYTES_OUT, buffer.size());
        config_.stats->inc_stat(openvpn::SessionStats::TUN_PACKETS_OUT, 1);
        return true;
    }

    std::string tun_name() const override
    {
        return device_.name;
    }
    std::string vpn_ip4() const override
    {
        return text(state_->vpn_ip4_addr);
    }
    std::string vpn_ip6() const override
    {
        return text(state_->vpn_ip6_addr);
    }
    std::string vpn_gw4() const override
    {
        return text(state_->vpn_ip4_gw);
    }
    std::string vpn_gw6() const override
    {
        return text(state_->vpn_ip6_gw);
    }
    int vpn_mtu() const override
    {
        return state_->mtu;
    }

    // The server changed its settings during the session.
    void apply_push_update(const openvpn::OptionList &options, openvpn::TransportClient &transport) override
    {
        stop();
        openvpn_io::post(readable_.get_executor(), [self = Ptr(this), options, &transport]
                         {
            openvpn::CryptoDCSettings unused{};
            self->tun_start(options, transport, unused); });
    }

  private:
    static std::string text(const openvpn::IP::Addr &address)
    {
        return address.specified() ? address.to_string() : "";
    }

    void count(openvpn::Error::Type error)
    {
        config_.stats->error(error);
    }

    // Take what has arrived, then wait for more. A few packets at a time, so that
    // the core can also do other work.
    void read()
    {
        for (int i = 0; i < 64; ++i)
        {
            if (halt_)
                return;
            DWORD size = 0;
            BYTE *packet = device_.wintun.receive(device_.session, &size);
            if (!packet)
            {
                const DWORD error = ::GetLastError();
                if (error == ERROR_NO_MORE_ITEMS)
                    return wait();
                halt_ = true;
                return parent_.tun_error(openvpn::Error::TUN_READ_ERROR,
                                         "the network adapter has disappeared (error " + std::to_string(error) + ")");
            }
            config_.frame->prepare(openvpn::Frame::READ_TUN, buffer_);
            const bool fits = size <= buffer_.remaining();
            if (fits)
                buffer_.write(packet, size);
            device_.wintun.release(device_.session, packet);
            if (!fits)
            {
                count(openvpn::Error::TUN_FRAMING_ERROR);
                continue;
            }
            config_.stats->inc_stat(openvpn::SessionStats::TUN_BYTES_IN, size);
            config_.stats->inc_stat(openvpn::SessionStats::TUN_PACKETS_IN, 1);
            parent_.tun_recv(buffer_);
        }
        openvpn_io::post(readable_.get_executor(), [self = Ptr(this)]
                         { self->read(); });
    }

    void wait()
    {
        readable_.async_wait([self = Ptr(this)](const openvpn_io::error_code &error)
                             {
            if (!error)
                self->read();
            else if (!self->halt_)
                self->parent_.tun_error(openvpn::Error::TUN_READ_ERROR, "cannot wait for the network adapter"); });
    }

    openvpn::TunClientParent &parent_;
    const openvpn::ExternalTun::Config config_;
    Acks &acks_;
    Device &device_;
    openvpn_io::windows::object_handle readable_;
    openvpn::TunProp::State::Ptr state_;
    openvpn::BufferAllocated buffer_;
    bool halt_ = false;
};

class TunFactory : public openvpn::TunClientFactory
{
  public:
    TunFactory(const openvpn::ExternalTun::Config &config, Acks &acks, Device &device)
        : config_(config), acks_(acks), device_(device)
    {
    }

    openvpn::TunClient::Ptr new_tun_client_obj(openvpn_io::io_context &io_context,
                                               openvpn::TunClientParent &parent,
                                               openvpn::TransportClient *) override
    {
        return openvpn::TunClient::Ptr(new TunClient(io_context, parent, config_, acks_, device_));
    }

    // The packets are plain memory to us, so every format of the core works.
    bool supports_epoch_data() override
    {
        return true;
    }

  private:
    const openvpn::ExternalTun::Config config_;
    Acks &acks_;
    Device &device_;
};

// Connects the core with the device.
class Client : public openvpn::ClientAPI::OpenVPNClient
{
  public:
    Client(Acks &acks, Device &device)
        : acks_(acks), device_(device)
    {
    }

    openvpn::TunClientFactory *new_tun_factory(const openvpn::ExternalTun::Config &config,
                                               const openvpn::OptionList &) override
    {
        return new TunFactory(config, acks_, device_); // the core takes it over
    }

  protected:
    Acks &acks_;

  private:
    Device &device_;
};

} // namespace platform
