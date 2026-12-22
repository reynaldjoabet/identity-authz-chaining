package identitychaining.zio.core.inmemory

import zio.{IO, ULayer, ZIO, ZLayer}

import identitychaining.core.domain.*
import identitychaining.core.domain.keys.KeySource
import identitychaining.zio.core.service.KeyResolutionService

/** Serves only [[identitychaining.core.domain.keys.KeySource.Static]] keys, entered by an administrator: no I/O. A
  * [[identitychaining.core.domain.keys.KeySource.Remote]] is an error, so use it where every party's keys are entered
  * by hand, or in tests.
  */
object StaticKeyResolutionService extends KeyResolutionService {

  def keysFor(source: KeySource): IO[String, VerificationKeys] = source match {
    case KeySource.Static(keys)     => ZIO.succeed(keys)
    case KeySource.Remote(location) => ZIO.fail(s"$location needs an HTTP key resolver")
  }

  def refresh(source: KeySource): IO[String, VerificationKeys] = keysFor(source)

  val layer: ULayer[KeyResolutionService] = ZLayer.succeed(this)
}
