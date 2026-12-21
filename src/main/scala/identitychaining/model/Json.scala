package identitychaining.model

import com.github.plokhotnyuk.jsoniter_scala.core.*

private[identitychaining] object Json {
  // The message may end up in an error or a log, so it must not contain a dump of the body.
  private val readerConfig = ReaderConfig.withAppendHexDumpToParseException(false)

  def read[A: JsonValueCodec](json: Array[Byte]): Either[String, A] =
    try Right(readFromArray[A](json, readerConfig))
    catch { case e: JsonReaderException => Left(e.getMessage) }

  /** A codec for a JSON object written and read by hand, for types whose JSON is not their fields one to one. */
  def objectCodec[A](encode: (A, JsonWriter) => Unit)(decode: JsonReader => A): JsonValueCodec[A] =
    new JsonValueCodec[A] {
      // jsoniter's convention: the value for a JSON null. None of these objects is ever null.
      def nullValue: A = null.asInstanceOf[A]

      def encodeValue(x: A, out: JsonWriter): Unit = {
        out.writeObjectStart()
        encode(x, out)
        out.writeObjectEnd()
      }

      def decodeValue(in: JsonReader, default: A): A = {
        if (!in.isNextToken('{')) in.decodeError("expected a JSON object")
        decode(in)
      }
    }

  /** Reads the members of an object whose `{` was read: `member` gets each key and must read or skip its value. */
  def readMembers(in: JsonReader)(member: String => Unit): Unit =
    if (!in.isNextToken('}')) {
      in.rollbackToken()
      while ({
        member(in.readKeyAsString())
        in.isNextToken(',')
      }) ()
      if (!in.isCurrentToken('}')) in.objectEndOrCommaError()
    }

  def writeString(out: JsonWriter, key: String, value: String): Unit = {
    out.writeNonEscapedAsciiKey(key)
    out.writeVal(value)
  }

  def writeLong(out: JsonWriter, key: String, value: Long): Unit = {
    out.writeNonEscapedAsciiKey(key)
    out.writeVal(value)
  }

  /** The string at the reader, or `None` for a JSON `null`. */
  def optionalString(in: JsonReader): Option[String] =
    if (in.isNextToken('n')) in.readNullOrError(None, "expected a string or null")
    else {
      in.rollbackToken()
      Some(in.readString(null))
    }

  /** The number at the reader, or `None` for a JSON `null`. */
  def optionalLong(in: JsonReader): Option[Long] =
    if (in.isNextToken('n')) in.readNullOrError(None, "expected a number or null")
    else {
      in.rollbackToken()
      Some(in.readLong())
    }
}
