package identitychaining.zio.core.service

import zio.IO

import identitychaining.core.domain.*
import identitychaining.core.domain.keys.KeySource

/** Finds the verification keys a [[identitychaining.core.domain.keys.KeySource]] names: a port, so where the keys come
  * from is up to the wiring. [[identitychaining.zio.core.inmemory.StaticKeyResolutionService]] serves hand-entered
  * keys; `identitychaining.zio.http.client.HttpKeyResolutionService` fetches the others over HTTPS.
  *
  * Both methods fail with a message that says why there are no keys.
  */
trait KeyResolutionService {

  /** The current keys, cached where they are fetched. */
  def keysFor(source: KeySource): IO[String, VerificationKeys]

  /** Fetch again, e.g. because no key matched a JWT's `kid` after a rotation. May return the cached set if it was
    * fetched very recently.
    */
  def refresh(source: KeySource): IO[String, VerificationKeys]
}
