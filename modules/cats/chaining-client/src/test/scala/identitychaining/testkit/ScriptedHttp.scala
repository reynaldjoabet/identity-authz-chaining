package identitychaining.testkit

import cats.effect.{IO, Ref}

import identitychaining.core.domain.*
import identitychaining.core.domain.oauth.{BasicCredentials, TokenRequestForm}
import identitychaining.core.service.OutgoingHttpService

/** An [[identitychaining.core.service.OutgoingHttpService]] with fixed answers per URL that records what was sent. A
  * URL with no answer fails, as an unreachable host does.
  */
final class ScriptedHttp private (
    documents: Map[HttpsUrl, String],
    answers: Map[HttpsUrl, (Int, String)],
    sent: Ref[IO, List[ScriptedHttp.Request]]
) extends OutgoingHttpService[IO] {
  import ScriptedHttp.Request

  /** The requests made, first one first. */
  def requests: IO[List[Request]] = sent.get.map(_.reverse)

  def getJson(url: HttpsUrl, maxBodyBytes: ByteLimit, timeout: PositiveDuration): IO[Either[String, Array[Byte]]] =
    sent.update(Request.Get(url) :: _).as(documents.get(url).map(_.getBytes("UTF-8")).toRight(s"GET $url failed"))

  def postForm(
      url: HttpsUrl,
      form: List[(String, String)],
      basic: Option[BasicCredentials],
      maxBodyBytes: ByteLimit,
      timeout: PositiveDuration
  ): IO[Either[String, (Int, Array[Byte])]] =
    sent
      .update(Request.Post(url, TokenRequestForm.of(form*), basic) :: _)
      .as(answers.get(url).map((status, body) => (status, body.getBytes("UTF-8"))).toRight(s"POST $url failed"))
}

object ScriptedHttp {

  enum Request derives CanEqual {
    case Get(url: HttpsUrl)
    case Post(url: HttpsUrl, form: TokenRequestForm, basic: Option[BasicCredentials])
  }

  /** @param documents
    *   the body of each GET
    * @param answers
    *   the status and body of each POST
    */
  def apply(
      documents: Map[HttpsUrl, String] = Map.empty,
      answers: Map[HttpsUrl, (Int, String)] = Map.empty
  ): IO[ScriptedHttp] =
    Ref.of[IO, List[Request]](Nil).map(new ScriptedHttp(documents, answers, _))
}
