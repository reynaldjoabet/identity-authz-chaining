package identitychaining.postgres

import com.nimbusds.jose.jwk.JWKSet
import io.github.iltotore.iron.RefinedType
import scala.util.Try

import identitychaining.core.domain.*
import identitychaining.core.domain.keys.{KeySource, RemoteKeyLocation}
import identitychaining.core.syntax.*

/** The checks behind the codecs of every database library, so that a row holds only checked values. */
private[identitychaining] object Columns {

  /** What iron knows about a refined string type. */
  type TextType[T] = RefinedType.Mirror[T] { type BaseType = String }

  /** A text column. */
  def refined[T](value: String)(using text: TextType[T]): Either[String, T] =
    // T is the type the mirror checks for, which the compiler can't see. iron's own codecs cast here too.
    text.ops.either(value).asInstanceOf[Either[String, T]].left.map(e => s"$value: $e")

  /** A text[] column. */
  def refinedList[T: TextType](values: List[String]): Either[String, List[T]] =
    values.traverseEither(refined[T](_))

  /** A column with a JWK Set, without its weak keys. */
  def jwks(json: String): Either[String, VerificationKeys] =
    for {
      set  <- Try(JWKSet.parse(json)).toEither.left.map(_ => "Should be a JWK Set")
      keys <- VerificationKeys.dropWeak(set.toPublicJWKSet)
    } yield keys

  /** For libraries whose codecs report an error by throwing. */
  def orThrow[A](column: Either[String, A]): A = column.fold(e => throw UnreadableRow(e), identity)

  /** The `jwks`, `jwks_uri` and `issuer_metadata` columns, of which exactly one is set. */
  def keySource(
      jwks: Option[VerificationKeys],
      jwksUri: Option[HttpsUrl],
      issuerMetadata: Option[IssuerId]
  ): Either[String, KeySource] =
    (jwks, jwksUri, issuerMetadata) match {
      case (Some(keys), None, None)   => Right(KeySource.Static(keys))
      case (None, Some(url), None)    => Right(KeySource.Remote(RemoteKeyLocation.JwksUrl(url)))
      case (None, None, Some(issuer)) => Right(KeySource.Remote(RemoteKeyLocation.FromMetadata(issuer)))
      case _                          => Left("Should have exactly one of jwks, jwks_uri and issuer_metadata")
    }
}
