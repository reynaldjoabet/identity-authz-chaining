package identitychaining.core.service

import cats.Monad
import cats.syntax.all.*
import com.nimbusds.jwt.SignedJWT

import identitychaining.core.domain.keys.KeySource

private[identitychaining] object SignatureVerificationService {

  /** Verifies a signature with the keys of `source` (see [[JwtService.verify]] for the result). If no key matches the
    * header, the signer may have rotated its keys, so they are refreshed once.
    *
    * @return
    *   Left if the keys cannot be fetched
    */
  def verify[F[_]: Monad](
      keys: KeyResolutionService[F],
      source: KeySource,
      jwt: SignedJWT
  ): F[Either[String, Option[Boolean]]] =
    keys.keysFor(source).map(_.map(JwtService.verify(jwt, _))).flatMap {
      case Right(None) => keys.refresh(source).map(_.map(JwtService.verify(jwt, _)))
      case known       => known.pure[F]
    }
}
