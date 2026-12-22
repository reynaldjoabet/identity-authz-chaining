package identitychaining.zio.testkit

import zio.http.{
  Body,
  Client,
  ClientSSLConfig,
  Headers,
  Method,
  Proxy,
  Request,
  Response,
  URL,
  Version,
  WebSocketApp,
  WebSocketChannel,
  WebSocketConfig,
  ZClient
}
import zio.{Scope, Task, Trace, ZIO}

/** A zio-http client whose requests are answered by a function, with no network. Unlike zio-http's `TestClient`, it
  * keeps the host of the URL, so the function can stand for several servers.
  */
object HandlerClient {

  def apply(answer: Request => Task[Response]): Client =
    ZClient.fromDriver(new ZClient.Driver[Any, Scope, Throwable] {

      def request(
          version: Version,
          method: Method,
          url: URL,
          headers: Headers,
          body: Body,
          sslConfig: Option[ClientSSLConfig],
          proxy: Option[Proxy]
      )(implicit trace: Trace): ZIO[Scope, Throwable, Response] =
        answer(Request(version = version, method = method, url = url, headers = headers, body = body))

      def socket[Env1](version: Version, url: URL, headers: Headers, app: WebSocketApp[Env1])(implicit
          trace: Trace,
          ev: Scope =:= Scope
      ): ZIO[Env1 & Scope, Throwable, Response] = noWebSockets

      override def socketChannel(version: Version, url: URL, headers: Headers, config: Option[WebSocketConfig])(implicit
          trace: Trace,
          ev: Scope =:= Scope
      ): ZIO[Scope, Throwable, (Response, WebSocketChannel)] = noWebSockets
    })

  private val noWebSockets: Task[Nothing] = ZIO.fail(UnsupportedOperationException("no WebSockets here"))
}
