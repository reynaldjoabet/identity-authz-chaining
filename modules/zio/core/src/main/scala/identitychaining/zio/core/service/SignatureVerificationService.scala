package identitychaining.zio.core.service

import com.nimbusds.jwt.SignedJWT
import zio.{IO, ZIO}

import identitychaining.core.domain.keys.KeySource
import identitychaining.core.service.JwtService

private[identitychaining] object SignatureVerificationService {

  /** Verifies a signature with the keys of `source` (see [[identitychaining.core.service.JwtService.verify]] for the
    * result). If no key matches the header, the signer may have rotated its keys, so they are refreshed once.
    *
    * Fails if the keys cannot be fetched.
    */
  def verify(keys: KeyResolutionService, source: KeySource, jwt: SignedJWT): IO[String, Option[Boolean]] =
    keys.keysFor(source).map(JwtService.verify(jwt, _)).flatMap {
      case None  => keys.refresh(source).map(JwtService.verify(jwt, _))
      case known => ZIO.succeed(known)
    }
}
