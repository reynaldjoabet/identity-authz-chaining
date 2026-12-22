package identitychaining.testkit

import io.zonky.test.db.postgres.embedded.EmbeddedPostgres
import java.nio.charset.StandardCharsets
import java.sql.{Connection, SQLException}
import java.util.concurrent.atomic.AtomicInteger
import javax.sql.DataSource
import scala.util.Using

/** A database with the empty tables of `V1__registrations.sql`, on a PostgreSQL that this JVM starts once. */
final class TestDatabase private (val name: String) {
  val host: String           = "localhost"
  val port: Int              = TestDatabase.server.getPort
  val user: String           = TestDatabase.User
  val dataSource: DataSource = TestDatabase.server.getDatabase(user, name)

  /** Runs `write` in one transaction, or says why the database refused it. */
  def write(write: Connection => Unit): Either[String, Unit] =
    Using.resource(dataSource.getConnection()) { connection =>
      connection.setAutoCommit(false)
      try {
        write(connection)
        Right(connection.commit())
      } catch { case e: SQLException => Left(e.getMessage) }
    }

  def drop(): Unit = TestDatabase.onServer(s"DROP DATABASE $name WITH (FORCE)")
}

object TestDatabase {
  private val User     = "postgres"
  private val Template = "registrations"
  private val count    = AtomicInteger()

  private lazy val server: EmbeddedPostgres = EmbeddedPostgres.start()

  // Copying a finished database is much faster than creating the tables for each test.
  private lazy val template: String = {
    val schema = Using.resource(getClass.getResourceAsStream("/db/migration/V1__registrations.sql")) { in =>
      String(in.readAllBytes(), StandardCharsets.UTF_8)
    }
    onServer(s"CREATE DATABASE $Template")
    execute(server.getDatabase(User, Template), schema)
    Template
  }

  /** Starts the server. The first start on a computer unpacks it, which can take longer than a test may. */
  def start(): Unit = synchronized { val _ = template }

  def create(): TestDatabase = synchronized {
    val name = s"test_${count.incrementAndGet()}"
    onServer(s"CREATE DATABASE $name TEMPLATE $template")
    new TestDatabase(name)
  }

  private def onServer(sql: String): Unit = execute(server.getPostgresDatabase, sql)

  private def execute(on: DataSource, sql: String): Unit =
    Using.resource(on.getConnection()) { connection =>
      Using.resource(connection.createStatement()) { statement =>
        val _ = statement.execute(sql)
      }
    }
}
