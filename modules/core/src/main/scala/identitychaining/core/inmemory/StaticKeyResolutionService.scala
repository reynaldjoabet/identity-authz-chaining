package identitychaining.core.inmemory

import cats.Applicative
import cats.syntax.all.*

import identitychaining.core.domain.*
import identitychaining.core.domain.keys.KeySource
import identitychaining.core.service.ports.KeyResolutionService

/** Serves only [[identitychaining.core.domain.keys.KeySource.Static]] keys, entered by an administrator: no I/O. A
  * [[identitychaining.core.domain.keys.KeySource.Remote]] is an error, so use it where every party's keys are entered
  * by hand, or in tests.
  */
final class StaticKeyResolutionService[F[_]: Applicative] extends KeyResolutionService[F] {

  def keysFor(source: KeySource): F[Either[String, VerificationKeys]] = source match {
    case KeySource.Static(keys)     => keys.asRight[String].pure[F]
    case KeySource.Remote(location) => s"$location needs an HTTP key resolver".asLeft[VerificationKeys].pure[F]
  }

  def refresh(source: KeySource): F[Either[String, VerificationKeys]] = keysFor(source)
}
