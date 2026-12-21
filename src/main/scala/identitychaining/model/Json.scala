package identitychaining.model

import com.github.plokhotnyuk.jsoniter_scala.core.*

private[identitychaining] object Json {
  // The message may end up in an error or a log, so it must not contain a dump of the body.
  private val readerConfig = ReaderConfig.withAppendHexDumpToParseException(false)

  def read[A: JsonValueCodec](json: Array[Byte]): Either[String, A] =
    try Right(readFromArray[A](json, readerConfig))
    catch { case e: JsonReaderException => Left(e.getMessage) }
}
