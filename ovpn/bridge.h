// C interface between the Go package and the OpenVPN 3 client library.
#ifndef SNAKE_OVPN_BRIDGE_H
#define SNAKE_OVPN_BRIDGE_H
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct ovpn_client ovpn_client;

// Makes OpenSSL read no configuration file (see bridge_impl.hpp). Before
// anything else uses OpenSSL.
void ovpn_no_openssl_conf(void);
// Whether a configuration file set OpenSSL's default properties to
// fips=yes, for the test of the above.
int ovpn_openssl_conf_read(void);
// Makes a client. h is passed back to the Go callbacks.
ovpn_client *ovpn_new(uintptr_t h);
// Checks a profile and stores it with the credentials. Returns NULL or
// an error text the caller frees.
char *ovpn_prepare(ovpn_client *c, const char *profile, const char *user, const char *pass);
// Connects and runs until ovpn_stop or a fatal error. Returns NULL or
// an error text the caller frees.
char *ovpn_run(ovpn_client *c);
void ovpn_stop(ovpn_client *c);
// Disconnects and connects again at once.
void ovpn_reconnect(ovpn_client *c);
// Stops trying to connect while the device has no network, and connects
// again when resumed (ClientAPI::OpenVPNClient::pause / resume).
void ovpn_pause(ovpn_client *c);
void ovpn_resume(ovpn_client *c);
// Bytes in and out so far.
void ovpn_stats(ovpn_client *c, uint64_t *in, uint64_t *out);
void ovpn_free(ovpn_client *c);
// Gives the library a packet to send through the tunnel. Only where the
// library is built with OPENVPN_EXTERNAL_TUN_FACTORY; otherwise packets
// travel over the socket pair and this does nothing.
void ovpn_tun_inject(ovpn_client *c, const uint8_t *data, size_t len);

#ifdef __cplusplus
}
#endif
#endif
