// Included at the end of ovpncli_unit.cpp, after the library itself:
// the tunnel device below uses the library's inner types, which are
// only complete inside that one unit.
//
// The OpenVPN 3 client with the tunnel device supplied by the host
// program (USE_TUN_BUILDER): the library asks for a file handle that
// carries IP packets, and gets one end of a socket pair from Go.
// (client/ovpncli.hpp is already included by the unit; it has no include guard.)

#include <atomic>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>

#include "bridge.h"

extern "C" {
// Implemented in Go (ovpn.go).
void snakeOvpnEvent(uintptr_t h, int error, int fatal, char *name, char *info);
void snakeOvpnLog(uintptr_t h, char *text);
int snakeOvpnProtect(uintptr_t h, int fd, char *remote, int ipv6);
int snakeOvpnEstablish(uintptr_t h, char *spec);
void snakeOvpnPacket(uintptr_t h, uint8_t *data, size_t len);
}

using namespace openvpn;

namespace {

char *dup(const std::string &s) { return strdup(s.c_str()); }
char *cs(const std::string &s) { return const_cast<char *>(s.c_str()); }

#ifdef OPENVPN_EXTERNAL_TUN_FACTORY
class Client;

// The tunnel device as calls instead of a file handle: the library's
// hook for a host that brings its own (openvpn/tun/extern). Packets
// from the server go to Go with snakeOvpnPacket; packets from Go arrive
// through Client::inject, posted to the library's thread.
class CallTun;

// Which tunnel device is running. The client and every device share
// it, so a device that ends after the client's own members are gone
// (the library's session is torn down last) still finds its lock.
// (Locking a destroyed mutex is an error on Windows.)
struct TunLink
{
    std::mutex lock;
    CallTun *tun = nullptr;
    // Packets from Go posted to the library's thread and not yet handed
    // over. Above maxQueued new ones are dropped, as a full tunnel
    // device would: a fast program on a slow tunnel must not grow
    // memory without end (the socket pair on other systems pushes back
    // with its buffer). The snakey tunnels keep 512 too.
    std::atomic<int> queued{0};
    static constexpr int maxQueued = 512;
};

class CallTun : public TunClient
{
  public:
    CallTun(openvpn_io::io_context &io, Client &owner_arg, const ExternalTun::Config &conf, TunClientParent &parent_arg);
    ~CallTun() override { stop(); }

    void tun_start(const OptionList &opt, TransportClient &transcli, CryptoDCSettings &) override;
    void stop() override;
    void set_disconnect() override {}
    bool tun_send(BufferAllocated &buf) override;
    std::string tun_name() const override { return "snake"; }
    std::string vpn_ip4() const override { return state->vpn_ip4_addr.specified() ? state->vpn_ip4_addr.to_string() : ""; }
    std::string vpn_ip6() const override { return state->vpn_ip6_addr.specified() ? state->vpn_ip6_addr.to_string() : ""; }
    std::string vpn_gw4() const override { return state->vpn_ip4_gw.specified() ? state->vpn_ip4_gw.to_string() : ""; }
    std::string vpn_gw6() const override { return state->vpn_ip6_gw.specified() ? state->vpn_ip6_gw.to_string() : ""; }
    int vpn_mtu() const override { return state->mtu; }
    void apply_push_update(const OptionList &opt, TransportClient &transcli) override
    {
        stop();
        CryptoDCSettings c{};
        tun_start(opt, transcli, c);
    }

    // A packet from Go, on the library's thread.
    void recv(const std::vector<uint8_t> &pkt)
    {
        if (!running)
            return;
        BufferAllocated buf;
        (*frame)[Frame::READ_TUN].prepare(buf);
        if (pkt.size() > buf.remaining())
            return;
        buf.write(pkt.data(), pkt.size());
        parent.tun_recv(buf);
    }

    openvpn_io::io_context &io_context;

  private:
    Client &owner;
    std::shared_ptr<TunLink> link;
    TunProp::Config tun_prop;
    Frame::Ptr frame;
    SessionStats::Ptr stats;
    TunClientParent &parent;
    TunProp::State::Ptr state;
    bool running = false;
};

class CallTunFactory : public TunClientFactory
{
  public:
    CallTunFactory(Client &owner_arg, const ExternalTun::Config &conf_arg) : owner(owner_arg), conf(conf_arg) {}
    TunClient::Ptr new_tun_client_obj(openvpn_io::io_context &io, TunClientParent &parent, TransportClient *) override
    {
        return TunClient::Ptr(new CallTun(io, owner, conf, parent));
    }
    bool supports_epoch_data() override { return true; }

  private:
    Client &owner;
    ExternalTun::Config conf;
};
#endif

class Client : public ClientAPI::OpenVPNClient
{
  public:
    explicit Client(uintptr_t handle) : h(handle) {}

    uintptr_t h;

#ifdef OPENVPN_EXTERNAL_TUN_FACTORY
    TunClientFactory *new_tun_factory(const ExternalTun::Config &conf, const OptionList &) override
    {
        return new CallTunFactory(*this, conf);
    }

    // The running tunnel device; set and cleared on the library's
    // thread, read by inject from Go's.
    std::shared_ptr<TunLink> link = std::make_shared<TunLink>();

    void inject(const uint8_t *data, size_t len);
#endif
    // What the server asked for, one setting per line, for Go.
    std::string spec;

    bool pause_on_connection_timeout() override { return false; }

    void event(const ClientAPI::Event &e) override
    {
        snakeOvpnEvent(h, e.error, e.fatal, cs(e.name), cs(e.info));
    }
    void acc_event(const ClientAPI::AppCustomControlMessageEvent &) override {}
    void log(const ClientAPI::LogInfo &l) override { snakeOvpnLog(h, cs(l.text)); }

    void external_pki_cert_request(ClientAPI::ExternalPKICertRequest &r) override
    {
        r.error = true;
        r.errorText = "external keys are not supported";
    }
    void external_pki_sign_request(ClientAPI::ExternalPKISignRequest &r) override
    {
        r.error = true;
        r.errorText = "external keys are not supported";
    }

    bool socket_protect(openvpn_io::detail::socket_type socket, std::string remote, bool ipv6) override
    {
        return snakeOvpnProtect(h, static_cast<int>(socket), cs(remote), ipv6) != 0;
    }

    bool tun_builder_new() override
    {
        spec.clear();
        return true;
    }
    bool tun_builder_set_layer(int layer) override { return layer == 3; }
    bool tun_builder_set_remote_address(const std::string &address, bool) override
    {
        spec += "remote " + address + "\n";
        return true;
    }
    bool tun_builder_add_address(const std::string &address, int prefix_length, const std::string &, bool, bool) override
    {
        spec += "address " + address + "/" + std::to_string(prefix_length) + "\n";
        return true;
    }
    bool tun_builder_set_route_metric_default(int) override { return true; }
    bool tun_builder_reroute_gw(bool ipv4, bool ipv6, unsigned int) override
    {
        if (ipv4)
            spec += "route 0.0.0.0/0\n";
        if (ipv6)
            spec += "route ::/0\n";
        return true;
    }
    bool tun_builder_add_route(const std::string &address, int prefix_length, int, bool) override
    {
        spec += "route " + address + "/" + std::to_string(prefix_length) + "\n";
        return true;
    }
    bool tun_builder_exclude_route(const std::string &address, int prefix_length, int, bool) override
    {
        spec += "exclude " + address + "/" + std::to_string(prefix_length) + "\n";
        return true;
    }
    bool tun_builder_set_dns_options(const DnsOptions &dns) override
    {
        for (const auto &[priority, server] : dns.servers)
            for (const auto &a : server.addresses)
                spec += "dns " + a.address + "\n";
        return true;
    }
    bool tun_builder_set_mtu(int mtu) override
    {
        spec += "mtu " + std::to_string(mtu) + "\n";
        return true;
    }
    bool tun_builder_set_session_name(const std::string &) override { return true; }
    bool tun_builder_add_proxy_bypass(const std::string &) override { return true; }
    bool tun_builder_set_proxy_auto_config_url(const std::string &) override { return true; }
    bool tun_builder_set_proxy_http(const std::string &, int) override { return true; }
    bool tun_builder_set_proxy_https(const std::string &, int) override { return true; }
    bool tun_builder_add_wins_server(const std::string &) override { return true; }
    bool tun_builder_set_allow_family(int, bool) override { return true; }
    bool tun_builder_set_allow_local_dns(bool) override { return true; }
    int tun_builder_establish() override { return snakeOvpnEstablish(h, cs(spec)); }
    bool tun_builder_persist() override { return false; }
    void tun_builder_teardown(bool) override {}
};

#ifdef OPENVPN_EXTERNAL_TUN_FACTORY
void CallTun::tun_start(const OptionList &opt, TransportClient &transcli, CryptoDCSettings &)
{
    if (running)
        return;
    try
    {
        const IP::Addr server_addr = transcli.server_endpoint_addr();
        if (!owner.tun_builder_new())
            throw Exception("tun_builder_new failed");
        parent.tun_pre_tun_config();
        // The server's settings, collected by the client's tun_builder_
        // methods as text for Go, the same as with a file handle.
        TunProp::configure_builder(&owner, state.get(), stats.get(), server_addr, tun_prop, opt, nullptr, false);
        if (owner.tun_builder_establish() < 0)
        {
            parent.tun_error(Error::TUN_IFACE_CREATE, "cannot make the tunnel device");
            return;
        }
        {
            std::lock_guard<std::mutex> hold(link->lock);
            link->tun = this;
        }
        running = true;
        parent.tun_connected();
    }
    catch (const std::exception &e)
    {
        stop();
        parent.tun_error(Error::TUN_SETUP_FAILED, e.what());
    }
}

void CallTun::stop()
{
    running = false;
    std::lock_guard<std::mutex> hold(link->lock);
    if (link->tun == this)
        link->tun = nullptr;
}

CallTun::CallTun(openvpn_io::io_context &io, Client &owner_arg, const ExternalTun::Config &conf, TunClientParent &parent_arg)
    : io_context(io), owner(owner_arg), link(owner_arg.link), tun_prop(conf.tun_prop), frame(conf.frame), stats(conf.stats), parent(parent_arg), state(new TunProp::State())
{
}

void Client::inject(const uint8_t *data, size_t len)
{
    std::lock_guard<std::mutex> hold(link->lock);
    CallTun *target = link->tun;
    if (!target)
        return;
    if (link->queued.fetch_add(1) >= TunLink::maxQueued)
    {
        link->queued.fetch_sub(1);
        return;
    }
    openvpn_io::post(target->io_context, [l = link, target, pkt = std::vector<uint8_t>(data, data + len)]
                     {
        l->queued.fetch_sub(1);
        // Still the same device? (It is only replaced on this thread.)
        if (l->tun == target)
            target->recv(pkt); });
}

bool CallTun::tun_send(BufferAllocated &buf)
{
    if (!running)
        return false;
    snakeOvpnPacket(owner.h, buf.data(), buf.size());
    return true;
}
#endif

} // namespace

// The library makes an OpenSSL context (OSSL_LIB_CTX) for its clients and
// frees it with the last one. But OpenSSL keeps state per thread for a
// context (its random generator) and frees it when the thread ends, by way
// of the context: a thread that ran a client which another thread then freed
// would use freed memory at its end (OPENSSL_thread_stop_ex(3)). Go decides
// which threads run what and which one ends. So the first client makes a
// context that stays, and the library uses it for all of them.
static void keep_openssl_context()
{
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    static std::once_flag once;
    std::call_once(once, []
                   {
        auto *keep = new OpenSSLContext::Config(); // never freed
        try
        {
            keep->load_private_key(""); // makes the context, then finds no key
        }
        catch (const std::exception &)
        {
        }
        ERR_clear_error(); });
#endif
}

struct ovpn_client
{
    explicit ovpn_client(uintptr_t h) : client(h) {}
    Client client;
};

extern "C" {

// The helper runs as root (SYSTEM on Windows) with an OpenSSL built by
// Homebrew or MSYS2 linked in. The first use of TLS would read that
// build's openssl.cnf, which can name a library to load: on a Mac it is
// in Homebrew's folder, which its user may change without a password.
// The helper needs nothing from it. The first call decides for the whole
// process (OPENSSL_init_crypto(3), OPENSSL_INIT_NO_LOAD_CONFIG). Linux
// keeps the system's own configuration, which only root can change.
void ovpn_no_openssl_conf(void)
{
#if !defined(__linux__) || defined(__ANDROID__)
    OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, nullptr);
#endif
}

int ovpn_openssl_conf_read(void)
{
    OPENSSL_init_ssl(0, nullptr);
    return EVP_default_properties_is_fips_enabled(nullptr);
}

ovpn_client *ovpn_new(uintptr_t h)
{
    keep_openssl_context();
    return new ovpn_client(h);
}

char *ovpn_prepare(ovpn_client *c, const char *profile, const char *user, const char *pass)
{
    try
    {
        ClientAPI::Config config;
        config.content = profile;
        config.dco = false;
#ifdef OPENVPN_PLATFORM_ANDROID
        // The library would rewrite excluded routes into included ones
        // for Android's VpnService before Android 13. The routes go to
        // the core here, as on every other system, never to VpnService.
        config.enableRouteEmulation = false;
#endif
        config.guiVersion = "snake";
        const ClientAPI::EvalConfig eval = c->client.eval_config(config);
        if (eval.error)
            return dup(eval.message);
        if (!eval.autologin)
        {
            if (!user || !*user)
                return dup("this tunnel needs a user name and password");
            ClientAPI::ProvideCreds creds;
            creds.username = user;
            creds.password = pass ? pass : "";
            const ClientAPI::Status st = c->client.provide_creds(creds);
            if (st.error)
                return dup(st.message);
        }
        return nullptr;
    }
    catch (const std::exception &e)
    {
        return dup(e.what());
    }
}

char *ovpn_run(ovpn_client *c)
{
    try
    {
        const ClientAPI::Status st = c->client.connect();
        if (st.error)
            return dup(st.status.empty() ? st.message : st.status + ": " + st.message);
        return nullptr;
    }
    catch (const std::exception &e)
    {
        return dup(e.what());
    }
}

void ovpn_stop(ovpn_client *c) { c->client.stop(); }

void ovpn_reconnect(ovpn_client *c) { c->client.reconnect(0); }

void ovpn_pause(ovpn_client *c) { c->client.pause("no network"); }

void ovpn_resume(ovpn_client *c) { c->client.resume(); }

void ovpn_stats(ovpn_client *c, uint64_t *in, uint64_t *out)
{
    try
    {
        const ClientAPI::TransportStats s = c->client.transport_stats();
        *in = static_cast<uint64_t>(s.bytesIn);
        *out = static_cast<uint64_t>(s.bytesOut);
    }
    catch (...)
    {
        *in = 0;
        *out = 0;
    }
}

void ovpn_free(ovpn_client *c) { delete c; }

void ovpn_tun_inject(ovpn_client *c, const uint8_t *data, size_t len)
{
#ifdef OPENVPN_EXTERNAL_TUN_FACTORY
    c->client.inject(data, len);
#else
    (void)c;
    (void)data;
    (void)len;
#endif
}

} // extern "C"
