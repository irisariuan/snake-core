//go:build openvpn3

// The OpenVPN 3 client with the tunnel device supplied by the host
// program (USE_TUN_BUILDER): the library asks for a file handle that
// carries IP packets, and gets one end of a socket pair from Go.
#include <client/ovpncli.hpp>

#include <cstdlib>
#include <cstring>
#include <string>

#include "bridge.h"

extern "C" {
// Implemented in Go (ovpn.go).
void snakeOvpnEvent(uintptr_t h, int error, int fatal, char *name, char *info);
void snakeOvpnLog(uintptr_t h, char *text);
int snakeOvpnProtect(uintptr_t h, int fd, char *remote, int ipv6);
int snakeOvpnEstablish(uintptr_t h, char *spec);
}

using namespace openvpn;

namespace {

char *dup(const std::string &s) { return strdup(s.c_str()); }
char *cs(const std::string &s) { return const_cast<char *>(s.c_str()); }

class Client : public ClientAPI::OpenVPNClient
{
  public:
    explicit Client(uintptr_t handle) : h(handle) {}

    uintptr_t h;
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

} // namespace

struct ovpn_client
{
    explicit ovpn_client(uintptr_t h) : client(h) {}
    Client client;
};

extern "C" {

ovpn_client *ovpn_new(uintptr_t h) { return new ovpn_client(h); }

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

} // extern "C"
