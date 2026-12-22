package identitychaining.testkit

import com.sun.net.httpserver.{HttpsConfigurator, HttpsParameters, HttpsServer}
import java.net.{InetAddress, InetSocketAddress}
import java.nio.file.{Files, Path}
import java.security.KeyStore
import java.util.Base64
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.{ExecutorService, Executors}
import javax.net.ssl.{KeyManagerFactory, SSLContext}
import zio.{Chunk, RIO, Scope, Task, UIO, ZIO}

/** An HTTPS server on localhost that answers `{}`, with a certificate no authority has signed.
  *
  * @param certificate
  *   its certificate, as PEM, for a client that should trust it
  * @param connections
  *   how many connections clients have opened so far
  */
final case class SelfSignedServer(port: Int, certificate: Chunk[Byte], connections: UIO[Int])

object SelfSignedServer {

  private val password = "changeit"

  /** Stops with the scope.
    *
    * @param host
    *   the host name in the certificate
    * @param drop
    *   which requests, counted from 1, it closes the connection on instead of answering
    */
  def start(host: String, drop: Int => Boolean = _ => false): RIO[Scope, SelfSignedServer] =
    for {
      directory <- ZIO.acquireRelease(ZIO.attemptBlocking(Files.createTempDirectory("self-signed")))(delete(_).orDie)
      keyStore  <- createKeyStore(directory.resolve("keys.p12"), host)
      context   <- sslContext(keyStore)
      opened    <- ZIO.succeed(AtomicInteger())
      threads   <- ZIO.acquireRelease(ZIO.succeed(Executors.newVirtualThreadPerTaskExecutor()))(t =>
        ZIO.succeed(t.shutdownNow()).unit
      )
      server <- ZIO.acquireRelease(ZIO.attemptBlocking(serve(context, threads, opened, drop)))(s =>
        ZIO.succeedBlocking(s.stop(0))
      )
    } yield SelfSignedServer(server.getAddress.getPort, pem(keyStore), ZIO.succeed(opened.get))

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

  private def serve(
      context: SSLContext,
      threads: ExecutorService,
      opened: AtomicInteger,
      drop: Int => Boolean
  ): HttpsServer = {
    val server = HttpsServer.create(InetSocketAddress(InetAddress.getLoopbackAddress, 0), 0)
    // Without threads of its own the server has one for everything, and a connection that sends no request blocks it.
    server.setExecutor(threads)
    server.setHttpsConfigurator(new HttpsConfigurator(context) {
      // Called once for each connection.
      override def configure(parameters: HttpsParameters): Unit = {
        val _ = opened.incrementAndGet()
        super.configure(parameters)
      }
    })
    val requests = AtomicInteger()
    val _        = server.createContext(
      "/",
      exchange => {
        if (!drop(requests.incrementAndGet())) {
          exchange.sendResponseHeaders(200, 2)
          exchange.getResponseBody.write("{}".getBytes("UTF-8"))
        }
        exchange.close()
      }
    )
    server.start()
    server
  }
}
