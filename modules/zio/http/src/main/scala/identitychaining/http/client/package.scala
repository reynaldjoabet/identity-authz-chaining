package identitychaining.http.client

import zio.http.netty.NettyConfig
import zio.http.{Client, ClientSSLConfig, ConnectionPoolConfig}
import zio.{Layer, ZLayer, durationInt}

import identitychaining.core.http.OutgoingAddresses

/** The zio-http client the library uses when the caller gives none. To share one connection pool, build it once and
  * provide it to both `ZioHttpCommonHttpClient.layer` and the rest of the application.
  *
  * It verifies that the other side's certificate is trusted and names the host. '''Do not use `Client.default` for
  * these calls:''' with no `ssl` in its config, zio-http accepts any certificate, so anyone on the network path could
  * hand this AS keys of their own and sign grants it accepts.
  *
  * It does not follow redirects: one could move a key fetch to a host the configuration never named.
  *
  * It opens a connection when a request needs one, and closes it after 30 seconds without use, except for one per host.
  * zio-http's `Fixed` pool would open all of them on the first request to a host, and replace every one that fails.
  *
  * @param maxConnectionsPerHost
  *   the most connections open at once to one host
  * @param trust
  *   which certificates are trusted: by default those of the JVM's default trust store. For domains with a private
  *   certificate authority, give its certificate, e.g. `ClientSSLConfig.FromCertFile`. Never `ClientSSLConfig.Default`,
  *   which trusts all.
  * @param addresses
  *   which addresses it may connect to (see [[OutgoingAddressResolver]])
  */
def verifyingClient(
    maxConnectionsPerHost: Int = 64,
    trust: ClientSSLConfig = ClientSSLConfig.FromSystemTrustStore,
    addresses: OutgoingAddresses = OutgoingAddresses.PublicOnly
): Layer[Throwable, Client] = {
  // Not a minimum of 0: closing such a pool waits forever if a broken connection is returned to it meanwhile (ZPool).
  val config = Client.Config.default
    .ssl(trust)
    .copy(connectionPool = ConnectionPoolConfig.Dynamic(1, maxConnectionsPerHost, 30.seconds))
    .connectionTimeout(10.seconds)
  (ZLayer.succeed(config) ++ ZLayer.succeed(NettyConfig.defaultWithFastShutdown) ++
    OutgoingAddressResolver.layer(addresses)) >>> Client.live
}
