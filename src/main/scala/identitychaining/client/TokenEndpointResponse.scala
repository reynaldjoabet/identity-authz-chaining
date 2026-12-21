package identitychaining.client

import cats.syntax.all.*
import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*

import identitychaining.model.Json

/** A token endpoint's answer as the client reads it: successful (RFC 6749 section 5.1, RFC 8693 section 2.2.1) or not
  * (RFC 6749 section 5.2). Unknown fields, such as a `refresh_token`, are ignored.
  */
private[client] object TokenEndpointResponse {

  final case class Body(
      accessToken: String,
      tokenType: String,
      issuedTokenType: Option[String] = None,
      expiresIn: Option[Long] = None,
      scope: Option[String] = None
  )

  private final case class ErrorBody(error: String, errorDescription: Option[String] = None)

  private given JsonValueCodec[Body] =
    JsonCodecMaker.make(CodecMakerConfig.withFieldNameMapper(JsonCodecMaker.enforce_snake_case))
  private given JsonValueCodec[ErrorBody] =
    JsonCodecMaker.make(CodecMakerConfig.withFieldNameMapper(JsonCodecMaker.enforce_snake_case))

  def read(status: Int, body: Array[Byte]): Either[ChainingClientError, Body] =
    if (status == 200)
      Json.read[Body](body).leftMap(e => ChainingClientError.InvalidResponse(s"token response: $e"))
    else
      Json.read[ErrorBody](body) match {
        case Right(e) => Left(ChainingClientError.OAuth(status, e.error, e.errorDescription))
        case Left(_)  => Left(ChainingClientError.InvalidResponse(s"token endpoint returned $status"))
      }
}
