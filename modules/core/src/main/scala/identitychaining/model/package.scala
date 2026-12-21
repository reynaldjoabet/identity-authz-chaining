package identitychaining.model

import com.github.plokhotnyuk.jsoniter_scala.core.*
import com.github.plokhotnyuk.jsoniter_scala.macros.*

// JSON helpers on top of jsoniter-scala. The JSON bodies are derived with JsonCodecMaker; jsoniter has no way to map a
// codec, so the two functions below add that, for checking what is read from other parties.

/** The config of every derived JSON body: snake_case names, as OAuth and its metadata use. `inline`, because
  * `JsonCodecMaker.make` reads its config while compiling and cannot see through a `val`.
  */
private[identitychaining] inline def makerConfig: CodecMakerConfig =
  CodecMakerConfig.withFieldNameMapper(JsonCodecMaker.enforce_snake_case)

// The message may end up in an error or a log, so it must not contain a dump of the body.
private val readerConfig = ReaderConfig.withAppendHexDumpToParseException(false)

/** Reads `json` as an `A`, with any parse failure as a message that does not quote the body. */
private[identitychaining] def readJson[A: JsonValueCodec](json: Array[Byte]): Either[String, A] =
  try Right(readFromArray[A](json, readerConfig))
  catch { case e: JsonReaderException => Left(e.getMessage) }

/** A codec for `A` that writes and reads its JSON as a `W`: `from` checks what is read, and its `Left` fails the read.
  */
private[identitychaining] def mappedCodec[W, A](wire: JsonValueCodec[W])(from: W => Either[String, A])(
    to: A => W
): JsonValueCodec[A] =
  new JsonValueCodec[A] {
    // jsoniter's convention: the value for a JSON null, also the start value of a required field. Never returned.
    def nullValue: A = null.asInstanceOf[A]

    def encodeValue(x: A, out: JsonWriter): Unit = wire.encodeValue(to(x), out)

    def decodeValue(in: JsonReader, default: A): A =
      from(wire.decodeValue(in, wire.nullValue)) match {
        case Right(a) => a
        case Left(e)  => in.decodeError(e)
      }
  }

private val stringJson: JsonValueCodec[String] = JsonCodecMaker.make

/** A codec for a type written as a JSON string, such as a refined type: `from` checks what is read, and its message is
  * reported after `what`, since jsoniter's own message does not name the field.
  */
private[identitychaining] def stringCodec[A](what: String)(from: String => Either[String, A])(
    to: A => String
): JsonValueCodec[A] =
  mappedCodec(stringJson)(from(_).left.map(e => s"$what: $e"))(to)
