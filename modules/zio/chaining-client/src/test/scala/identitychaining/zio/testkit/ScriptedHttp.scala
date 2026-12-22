package identitychaining.zio.testkit

import zio.{IO, Ref, UIO, ZIO}

import identitychaining.core.domain.*
import identitychaining.core.domain.oauth.{BasicCredentials, TokenRequestForm}
import identitychaining.zio.core.service.OutgoingHttpService

/** An [[identitychaining.zio.core.service.OutgoingHttpService]] with fixed answers per URL that records what was sent.
  * A URL with no answer fails, as an unreachable host does.
  */
final class ScriptedHttp private (
    documents: Map[HttpsUrl, String],
    answers: Map[HttpsUrl, (Int, String)],
    sent: Ref[List[ScriptedHttp.Request]]
) extends OutgoingHttpService {
  import ScriptedHttp.Request

  /** The requests made, first one first. */
  def requests: UIO[List[Request]] = sent.get.map(_.reverse)

  def posts: UIO[List[Request.Post]] = requests.map(_.collect { case p: Request.Post => p })

  def getJson(url: HttpsUrl, maxBodyBytes: ByteLimit, timeout: PositiveDuration): IO[String, Array[Byte]] =
    sent.update(Request.Get(url) :: _) *>
      ZIO.fromOption(documents.get(url)).mapBoth(_ => s"GET $url failed", _.getBytes("UTF-8"))

  def postForm(
      url: HttpsUrl,
      form: List[(String, String)],
      basic: Option[BasicCredentials],
      maxBodyBytes: ByteLimit,
      timeout: PositiveDuration
  ): IO[String, (Int, Array[Byte])] =
    sent.update(Request.Post(url, TokenRequestForm.of(form*), basic) :: _) *>
      ZIO
        .fromOption(answers.get(url))
        .mapBoth(_ => s"POST $url failed", (status, body) => (status, body.getBytes("UTF-8")))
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
  def make(
      documents: Map[HttpsUrl, String] = Map.empty,
      answers: Map[HttpsUrl, (Int, String)] = Map.empty
  ): UIO[ScriptedHttp] =
    Ref.make(List.empty[Request]).map(new ScriptedHttp(documents, answers, _))
}
