package identitychaining.core.service

import cats.effect.{Deferred, IO, Ref}
import cats.syntax.all.*
import com.github.plokhotnyuk.jsoniter_scala.core.JsonValueCodec
import munit.CatsEffectSuite

import identitychaining.core.domain.TokenRequestLimit
import identitychaining.core.domain.oauth.{BasicCredentials, GrantType, OAuthError, TokenRequestForm}

class TokenRequestLimiterSuite extends CatsEffectSuite {

  private def service(answer: IO[Either[OAuthError, Int]]) = new GrantTypeService[IO] {
    type Response = Int
    def grantType: GrantType               = GrantType.JwtBearer
    def responseCodec: JsonValueCodec[Int] = fail("the limiter does not write answers")
    def handle(basic: Option[BasicCredentials], form: TokenRequestForm): IO[Either[OAuthError, Int]] = answer
  }

  private def ask(service: GrantTypeService[IO]): IO[Either[OAuthError, Any]] =
    service.handle(None, TokenRequestForm(Map.empty)).map(_.widen[Any])

  test("one request over the limit is refused at once, and the others are answered") {
    for {
      go      <- Deferred[IO, Unit]
      started <- Ref.of[IO, Int](0)
      limiter <- TokenRequestLimiter.make[IO](TokenRequestLimit(2))
      slow = limiter.limited(service(started.update(_ + 1) *> go.get.as(Right(1))))
      // The limit is shared by the services, as they share the server.
      other = limiter.limited(service(IO.pure(Right(2))))
      running <- List.fill(2)(ask(slow)).parSequence.start
      _       <- (IO.cede *> started.get).iterateUntil(_ == 2)
      refused <- ask(other)
      _       <- go.complete(())
      answers <- running.joinWithNever
      after   <- ask(other)
    } yield {
      assert(refused.left.exists(e => e.status == 503 && e.retryAfter.nonEmpty), refused)
      assert(answers.forall(_.isRight), answers)
      assert(after.isRight, after)
    }
  }

  test("a request that fails, crashes or is cancelled gives its place back") {
    for {
      limiter <- TokenRequestLimiter.make[IO](TokenRequestLimit(1))
      _       <- ask(limiter.limited(service(IO.pure(Left(OAuthError.invalidGrant("no"))))))
      _       <- ask(limiter.limited(service(IO.raiseError(RuntimeException("crash"))))).attempt
      started <- Deferred[IO, Unit]
      stuck   <- ask(limiter.limited(service(started.complete(()) *> IO.never))).start
      _       <- started.get
      _       <- stuck.cancel
      after   <- ask(limiter.limited(service(IO.pure(Right(1)))))
    } yield assert(after.isRight, after)
  }
}
