package identitychaining.zio.http.client

import zio.http.netty.NettyConfig
import zio.http.{Client, ClientSSLConfig, ConnectionPoolConfig, DnsResolver}
import zio.{Layer, ZLayer, durationInt}

/** The zio-http client the library uses when the caller gives none. To share one connection pool, build it once and
  * provide it to both `ZioHttpOutgoingHttpService.layer` and the rest of the application.
  *
  * It verifies that the other side's certificate is trusted and names the host. '''Do not use `Client.default` for
  * these calls:''' with no `ssl` in its config, zio-http accepts any certificate, so anyone on the network path could
  * hand this AS keys of their own and sign grants it accepts.
  *
  * It does not follow redirects: one could move a key fetch to a host the configuration never named.
  *
  * @param maxConnectionsPerHost
  *   the most connections open at once to one host
  * @param trust
  *   which certificates are trusted: by default those of the JVM's default trust store. For domains with a private
  *   certificate authority, give its certificate, e.g. `ClientSSLConfig.FromCertFile`. Never `ClientSSLConfig.Default`,
  *   which trusts all.
  */
def verifyingClient(
    maxConnectionsPerHost: Int = 64,
    trust: ClientSSLConfig = ClientSSLConfig.FromSystemTrustStore
): Layer[Throwable, Client] = {
  val config = Client.Config.default
    .ssl(trust)
    .copy(connectionPool = ConnectionPoolConfig.Fixed(maxConnectionsPerHost))
    .connectionTimeout(10.seconds)
  (ZLayer.succeed(config) ++ ZLayer.succeed(NettyConfig.defaultWithFastShutdown) ++ DnsResolver.default) >>> Client.live
}
