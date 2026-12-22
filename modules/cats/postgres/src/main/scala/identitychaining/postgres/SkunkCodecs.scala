package identitychaining.postgres

import skunk.Codec
import skunk.codec.all._text
import skunk.data.Arr

private[identitychaining] object SkunkCodecs {

  /** `text[]` as a list. */
  val textList: Codec[List[String]] = _text.imap(_.flattenTo(List))(Arr.fromFoldable(_))
}
