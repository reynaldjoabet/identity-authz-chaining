package identitychaining.zio.testkit

import com.sun.net.httpserver.{HttpsConfigurator, HttpsServer}
import java.net.{InetAddress, InetSocketAddress}
import java.nio.file.{Files, Path}
import java.security.KeyStore
import java.util.Base64
import javax.net.ssl.{KeyManagerFactory, SSLContext}
import zio.{Chunk, RIO, Scope, Task, ZIO}

/** An HTTPS server on localhost that answers `{}`, with a certificate no authority has signed.
  *
  * @param certificate
  *   its certificate, as PEM, for a client that should trust it
  */
final case class SelfSignedServer(port: Int, certificate: Chunk[Byte])

object SelfSignedServer {

  private val password = "changeit"

  /** Stops with the scope.
    *
    * @param host
    *   the host name in the certificate
    */
  def start(host: String): RIO[Scope, SelfSignedServer] =
    for {
      directory <- ZIO.acquireRelease(ZIO.attemptBlocking(Files.createTempDirectory("self-signed")))(delete(_).orDie)
      keyStore  <- createKeyStore(directory.resolve("keys.p12"), host)
      context   <- sslContext(keyStore)
      server    <- ZIO.acquireRelease(ZIO.attemptBlocking(serve(context)))(s => ZIO.succeedBlocking(s.stop(0)))
    } yield SelfSignedServer(server.getAddress.getPort, pem(keyStore))

  private def delete(directory: Path): Task[Unit] = ZIO.attemptBlocking {
    directory.toFile.listFiles.foreach(f => Files.delete(f.toPath))
    Files.delete(directory)
  }

  /** The JDK has no public API that creates a certificate, but it ships `keytool`. */
  private def createKeyStore(file: Path, host: String): Task[KeyStore] = ZIO.attemptBlocking {
    val keytool = Path.of(System.getProperty("java.home"), "bin", "keytool").toString
    val process = ProcessBuilder(
      List(keytool, "-genkeypair", "-alias", "server", "-keyalg", "EC", "-dname", s"CN=$host") ++
        List("-ext", s"san=dns:$host", "-validity", "1", "-storetype", "PKCS12") ++
        List("-keystore", file.toString, "-storepass", password)*
    ).redirectErrorStream(true).start()
    val output = String(process.getInputStream.readAllBytes(), "UTF-8")
    if (process.waitFor() == 0) KeyStore.getInstance(file.toFile, password.toCharArray)
    else throw IllegalStateException(s"keytool: $output")
  }

  private def pem(keys: KeyStore): Chunk[Byte] = {
    val base64 = Base64.getMimeEncoder.encodeToString(keys.getCertificate("server").getEncoded)
    Chunk.fromArray(s"-----BEGIN CERTIFICATE-----\n$base64\n-----END CERTIFICATE-----\n".getBytes("UTF-8"))
  }

  private def sslContext(keys: KeyStore): Task[SSLContext] = ZIO.attemptBlocking {
    val managers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm)
    managers.init(keys, password.toCharArray)
    val context = SSLContext.getInstance("TLS")
    context.init(managers.getKeyManagers, null, null)
    context
  }

  private def serve(context: SSLContext): HttpsServer = {
    val server = HttpsServer.create(InetSocketAddress(InetAddress.getLoopbackAddress, 0), 0)
    server.setHttpsConfigurator(HttpsConfigurator(context))
    val _ = server.createContext(
      "/",
      exchange => {
        exchange.sendResponseHeaders(200, 2)
        exchange.getResponseBody.write("{}".getBytes("UTF-8"))
        exchange.close()
      }
    )
    server.start()
    server
  }
}
