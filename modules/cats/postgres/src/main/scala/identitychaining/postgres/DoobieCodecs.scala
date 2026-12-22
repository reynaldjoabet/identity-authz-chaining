package identitychaining.postgres

import cats.Show
import org.typelevel.doobie.Get
import org.typelevel.doobie.postgres.implicits.*

import identitychaining.core.domain.{ClientSecretHash, VerificationKeys}
import identitychaining.postgres.Columns.TextType

/** The columns that iron-doobie has no codec for. */
private[identitychaining] object DoobieCodecs {
  given [T: TextType] => Get[List[T]] = Get[List[String]].map(values => Columns.orThrow(Columns.refinedList[T](values)))

  given Get[VerificationKeys] = Get[String].temap(Columns.jwks)

  given Get[ClientSecretHash] = {
    // The error names the value that was refused, and this one is a secret's hash.
    given Show[String] = Show.show(_ => "[redacted]")
    Get[String].temap(ClientSecretHash.fromHex)
  }
}
