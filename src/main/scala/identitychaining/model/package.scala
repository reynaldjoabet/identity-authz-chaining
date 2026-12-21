package identitychaining.model

import com.github.plokhotnyuk.jsoniter_scala.core.*

// JSON helpers for the hand-written jsoniter-scala codecs (the token responses and OAuthError) and for reading
// untrusted JSON from other parties.

// The message may end up in an error or a log, so it must not contain a dump of the body.
private val readerConfig = ReaderConfig.withAppendHexDumpToParseException(false)

/** Reads `json` as an `A`, with any parse failure as a message that does not quote the body. */
private[identitychaining] def readJson[A: JsonValueCodec](json: Array[Byte]): Either[String, A] =
  try Right(readFromArray[A](json, readerConfig))
  catch { case e: JsonReaderException => Left(e.getMessage) }

/** A codec for a JSON object written and read by hand, for types whose JSON is not their fields one to one. */
private[identitychaining] def jsonObjectCodec[A](encode: (A, JsonWriter) => Unit)(
    decode: JsonReader => A
): JsonValueCodec[A] =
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

extension (in: JsonReader) {

  /** Reads the members of an object whose `{` was read: `member` gets each key and must read or skip its value. */
  private[identitychaining] def readMembers(member: String => Unit): Unit =
    if (!in.isNextToken('}')) {
      in.rollbackToken()
      while ({
        member(in.readKeyAsString())
        in.isNextToken(',')
      }) ()
      if (!in.isCurrentToken('}')) in.objectEndOrCommaError()
    }

  /** The string at the reader, or `None` for a JSON `null`. */
  private[identitychaining] def optionalString(): Option[String] =
    if (in.isNextToken('n')) in.readNullOrError(None, "expected a string or null")
    else {
      in.rollbackToken()
      Some(in.readString(null))
    }

  /** The number at the reader, or `None` for a JSON `null`. */
  private[identitychaining] def optionalLong(): Option[Long] =
    if (in.isNextToken('n')) in.readNullOrError(None, "expected a number or null")
    else {
      in.rollbackToken()
      Some(in.readLong())
    }
}

extension (out: JsonWriter) {

  /** Writes the member `"key": value`. The key must be ASCII that needs no escaping, as every key here is. */
  private[identitychaining] def writeMember(key: String, value: String): Unit = {
    out.writeNonEscapedAsciiKey(key)
    out.writeVal(value)
  }

  /** Writes the member `"key": value`. The key must be ASCII that needs no escaping, as every key here is. */
  private[identitychaining] def writeMember(key: String, value: Long): Unit = {
    out.writeNonEscapedAsciiKey(key)
    out.writeVal(value)
  }
}
