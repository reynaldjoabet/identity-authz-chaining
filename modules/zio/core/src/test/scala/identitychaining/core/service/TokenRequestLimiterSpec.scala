package identitychaining.core.service

import com.github.plokhotnyuk.jsoniter_scala.core.JsonValueCodec
import zio.test.{Spec, ZIOSpecDefault, assertTrue}
import zio.{IO, Promise, Ref, ZIO}

import identitychaining.core.domain.TokenRequestLimit
import identitychaining.core.domain.oauth.{BasicCredentials, GrantType, OAuthError, TokenRequestForm}

object TokenRequestLimiterSpec extends ZIOSpecDefault {

  private def service(answer: IO[OAuthError, Int]) = new GrantTypeService {
    type Response = Int
    def grantType: GrantType               = GrantType.JwtBearer
    def responseCodec: JsonValueCodec[Int] = throw AssertionError("the limiter does not write answers")
    def handle(basic: Option[BasicCredentials], form: TokenRequestForm): IO[OAuthError, Int] = answer
  }

  private def ask(service: GrantTypeService): IO[OAuthError, Any] =
    service.handle(None, TokenRequestForm(Map.empty))

  def spec: Spec[Any, Any] = suite("TokenRequestLimiter")(
    test("one request over the limit is refused at once, and the others are answered") {
      for {
        go      <- Promise.make[Nothing, Unit]
        started <- Ref.make(0)
        limiter <- TokenRequestLimiter.make(TokenRequestLimit(2))
        slow = limiter.limited(service(started.update(_ + 1) *> go.await.as(1)))
        // The limit is shared by the services, as they share the server.
        other = limiter.limited(service(ZIO.succeed(2)))
        running <- ZIO.foreachPar(List.fill(2)(()))(_ => ask(slow).either).fork
        _       <- (ZIO.yieldNow *> started.get).repeatUntil(_ == 2)
        refused <- ask(other).either
        _       <- go.succeed(())
        answers <- running.join
        after   <- ask(other).either
      } yield assertTrue(
        refused.left.exists(e => e.status == 503 && e.retryAfter.nonEmpty),
        answers.forall(_.isRight),
        after.isRight
      )
    },
    test("a request that fails, crashes or is interrupted gives its place back") {
      for {
        limiter <- TokenRequestLimiter.make(TokenRequestLimit(1))
        _       <- ask(limiter.limited(service(ZIO.fail(OAuthError.invalidGrant("no"))))).either
        _       <- ask(limiter.limited(service(ZIO.die(RuntimeException("crash"))))).exit
        started <- Promise.make[Nothing, Unit]
        stuck   <- ask(limiter.limited(service(started.succeed(()) *> ZIO.never))).fork
        _       <- started.await
        _       <- stuck.interrupt
        after   <- ask(limiter.limited(service(ZIO.succeed(1)))).either
      } yield assertTrue(after.isRight)
    }
  )
}
