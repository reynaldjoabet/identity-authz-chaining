package identitychaining.postgres

import com.augustnagro.magnum.DbCodec
import com.augustnagro.magnum.pg.PgCodec.ListCodec

import identitychaining.core.domain.{ClientSecretHash, VerificationKeys}
import identitychaining.postgres.Columns.TextType

/** Magnum has no iron module, so these check the refined types. A codec reports an error by throwing. */
private[identitychaining] object MagnumCodecs {
  given [T <: String: TextType] => DbCodec[T] =
    DbCodec[String].biMap(value => Columns.orThrow(Columns.refined[T](value)), identity)

  /** `text[]` as a list. */
  given [T <: String: TextType] => DbCodec[List[T]] =
    ListCodec[String].biMap(values => Columns.orThrow(Columns.refinedList[T](values)), identity)

  given DbCodec[VerificationKeys] =
    DbCodec[String].biMap(json => Columns.orThrow(Columns.jwks(json)), _.toString)

  given DbCodec[ClientSecretHash] =
    DbCodec[String].biMap(hex => Columns.orThrow(ClientSecretHash.fromHex(hex)), _ => readOnly("secret_sha256"))

  /** A codec of Magnum always goes both ways. */
  private def readOnly(column: String): Nothing = throw UnsupportedOperationException(s"$column is only read")
}
