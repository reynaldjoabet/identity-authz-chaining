package identitychaining.redemption

import cats.data.EitherT
import cats.effect.{Clock, Sync}
import cats.syntax.all.*
import com.nimbusds.jwt.{JWTClaimsSet, SignedJWT}
import java.time.Instant
import scala.jdk.CollectionConverters.*

import identitychaining.jwt.Jose
import identitychaining.keys.KeyResolver
import identitychaining.model.*
import identitychaining.oauth.ReplayGuard

/** The checked contents of a JWT grant.
  *
  * @param scope
  *   the scopes A's AS put in the grant, or None if it has no `scope` claim
  * @param clientId
  *   the `client_id` claim: the client in domain A that asked for the grant (RFC 8693 section 4.3)
  */
final case class GrantClaims(
    issuer: IssuerId,
    subject: Subject,
    audience: List[String],
    expiresAt: Instant,
    issuedAt: Option[Instant],
    jwtId: Option[JwtId],
    scope: Option[Set[Scope]],
    clientId: Option[String],
    claims: Map[ExtraClaimName, AnyRef]
)

/** A grant that passed every check, with the domain it came from. */
final case class ValidatedGrant(domain: TrustedDomain, claims: GrantClaims)

/** Why a grant was refused. All are `invalid_grant` (RFC 7523 section 3.1), except keys that cannot be fetched. */
enum GrantError derives CanEqual {
  case Malformed(reason: String)
  case UntrustedIssuer(issuer: String)
  case WrongType(found: Option[String])
  case DisallowedAlgorithm(alg: String)
  case NoMatchingKey
  case BadSignature
  case KeysUnavailable(reason: String)
  case InvalidClaims(reason: String)
  case Expired
  case Replayed
}

/** Checks a JWT grant the way RFC 7523 section 3 says, as RFC 10092 section 2.4.2 requires.
  *
  * `iss` selects the trusted domain before anything else, and only that domain's keys are used. `aud` must name this
  * AS. `exp` is required, and with the default config `iat` and `jti` too; the `jti` is then accepted once.
  */
final class GrantValidator[F[_]: Sync](
    config: RedemptionConfig,
    domains: TrustedDomains,
    keys: KeyResolver[F],
    replay: ReplayGuard[F]
) {

  private type Result[A] = EitherT[F, GrantError, A]

  def validate(assertion: Assertion): F[Either[GrantError, ValidatedGrant]] = {
    val checks: Result[ValidatedGrant] = for {
      now      <- EitherT.liftF(Clock[F].realTimeInstant)
      (jwt, c) <- EitherT.fromEither[F](
        Jose.parse(assertion.value, config.maxAssertionBytes).leftMap(GrantError.Malformed(_))
      )
      iss = Option(c.getIssuer).getOrElse("")
      domain <- EitherT.fromOption[F](domains.forIssuer(iss), GrantError.UntrustedIssuer(iss))
      _      <- EitherT.cond[F](
        domain.expectedType.accepts(jwt.getHeader),
        (),
        GrantError.WrongType(Option(jwt.getHeader.getType).map(_.getType))
      )
      _ <- EitherT.cond[F](
        config.allowedAlgorithms.contains(jwt.getHeader.getAlgorithm),
        (),
        GrantError.DisallowedAlgorithm(jwt.getHeader.getAlgorithm.getName)
      )
      _      <- verifySignature(jwt, domain)
      claims <- EitherT.fromEither[F](checkClaims(domain, c, now))
      _      <- claims.jwtId.traverse_ { jti =>
        EitherT(replay.firstUse(domain.id, jti, acceptedUntil(claims.expiresAt), now).map { fresh =>
          Either.cond(fresh, (), GrantError.Replayed)
        })
      }
    } yield ValidatedGrant(domain, claims)
    checks.value
  }

  /** If no key matches, A's AS may have rotated its keys: refresh once and try again. */
  private def verifySignature(jwt: SignedJWT, domain: TrustedDomain): Result[Unit] =
    EitherT(keys.keysFor(domain.keys)).leftMap(GrantError.KeysUnavailable(_)).flatMap { set =>
      Jose.verify(jwt, set) match {
        case Some(ok) => EitherT.cond[F](ok, (), GrantError.BadSignature)
        case None     =>
          EitherT(keys.refresh(domain.keys)).leftMap(GrantError.KeysUnavailable(_)).flatMap { fresh =>
            EitherT.fromEither[F](Jose.verify(jwt, fresh) match {
              case Some(true)  => Right(())
              case Some(false) => Left(GrantError.BadSignature)
              case None        => Left(GrantError.NoMatchingKey)
            })
          }
      }
    }

  /** When a grant stops being accepted. The replay check must remember it for exactly as long. */
  private def acceptedUntil(exp: Instant): Instant = exp.plusMillis(config.clockSkew.toMillis)

  private def checkClaims(domain: TrustedDomain, c: JWTClaimsSet, now: Instant): Either[GrantError, GrantClaims] = {
    val skew                    = config.clockSkew.toMillis
    def invalid(reason: String) = GrantError.InvalidClaims(reason)
    for {
      sub <- Subject.either(Option(c.getSubject).getOrElse("")).leftMap(_ => invalid("sub is missing"))
      aud = Jose.audiences(c)
      _   <- Either.cond(aud.nonEmpty, (), invalid("aud is missing"))
      _   <- Either.cond(aud.exists(acceptsAudience), (), invalid("aud does not name this authorization server"))
      _   <- Either.cond(!config.requireSingleAudience || aud.sizeIs == 1, (), invalid("aud must be a single value"))
      exp <- Option(c.getExpirationTime).map(_.toInstant).toRight(invalid("exp is missing"))
      _   <- Either.cond(now.isBefore(acceptedUntil(exp)), (), GrantError.Expired)
      iat = Option(c.getIssueTime).map(_.toInstant)
      _ <- Either.cond(iat.isDefined || !config.requireIssuedAt, (), invalid("iat is missing"))
      _ <- Either.cond(iat.forall(!_.isAfter(now.plusMillis(skew))), (), invalid("iat is in the future"))
      _ <- Either.cond(iat.forall(exp.isAfter), (), invalid("exp is not after iat"))
      _ <- Either.cond(
        !exp.isAfter(iat.getOrElse(now).plusMillis(config.maxGrantLifetime.toMillis)),
        (),
        invalid(s"grant lifetime exceeds ${config.maxGrantLifetime}")
      )
      _ <- Either.cond(
        Option(c.getNotBeforeTime).forall(!_.toInstant.isAfter(now.plusMillis(skew))),
        (),
        invalid("nbf is in the future")
      )
      jti <- Option(c.getJWTID).filter(_.nonEmpty) match {
        case Some(j)                     => Right(Some(JwtId.assume(j)))
        case None if config.requireJwtId => Left(invalid("jti is missing"))
        case None                        => Right(None)
      }
      scopeStr <- Jose.stringClaim(c, "scope").leftMap(invalid)
      scope    <- scopeStr.traverse(Scope.parse).leftMap(e => invalid(s"scope: $e"))
      clientId <- Jose.stringClaim(c, "client_id").leftMap(invalid)
    } yield GrantClaims(domain.issuer, sub, aud, exp, iat, jti, scope, clientId, extraClaims(c))
  }

  private def acceptsAudience(aud: String): Boolean =
    aud == config.issuer || (config.acceptTokenEndpointAsAudience && aud == config.tokenEndpoint)

  private def extraClaims(c: JWTClaimsSet): Map[ExtraClaimName, AnyRef] =
    c.getClaims.asScala.toMap.flatMap { case (name, value) =>
      ExtraClaimName.option(name).flatMap(n => Option(value).map(n -> _))
    }
}
