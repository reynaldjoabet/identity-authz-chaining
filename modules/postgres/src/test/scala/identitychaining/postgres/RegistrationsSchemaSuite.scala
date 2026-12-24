package identitychaining.postgres

import java.sql.{Connection, SQLException}
import munit.FunSuite
import scala.annotation.tailrec
import scala.concurrent.duration.*
import scala.concurrent.{Await, Future, blocking}
import scala.util.Using

import identitychaining.testkit.RegistrationRows.update
import identitychaining.testkit.TestDatabase

/** What the tables and the database user guarantee by themselves, whatever the database library. */
class RegistrationsSchemaSuite extends FunSuite {
  import scala.concurrent.ExecutionContext.Implicits.global

  // The first start downloads the image.
  override val munitTimeout: Duration = 3.minutes

  private val database = FunFixture[TestDatabase](_ => TestDatabase.create(), _.drop())

  private def count(connection: Connection, sql: String): Int =
    Using.resource(connection.createStatement()) { statement =>
      val rows = statement.executeQuery(sql)
      val _    = rows.next()
      rows.getInt(1)
    }

  private def insertDomain(connection: Connection): Unit = {
    update("INSERT INTO target_domain (id, issuer) VALUES ('b', 'https://b.example')")(connection)
    update("INSERT INTO target_domain_resource (resource, domain_id) VALUES ('https://api.b.example', 'b')")(connection)
    update("INSERT INTO target_domain_audience (audience, domain_id) VALUES ('b', 'b')")(connection)
  }

  /** Until `other` waits for a lock, or has ended without waiting for one. */
  @tailrec private def awaitLockOrEnd(watcher: Connection, other: Future[Any]): Unit = {
    val waiting =
      "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'"
    if (!other.isCompleted && count(watcher, waiting) == 0) {
      Thread.sleep(10)
      awaitLockOrEnd(watcher, other)
    }
  }

  database.test("two transactions can't each remove one of a domain's last two names") { db =>
    assertEquals(db.write(insertDomain), Right(()))
    Using.Manager { use =>
      val first   = use(db.ownerDataSource.getConnection())
      val watcher = use(db.ownerDataSource.getConnection())
      first.setAutoCommit(false)
      update("DELETE FROM target_domain_resource")(first)
      update("SET CONSTRAINTS ALL IMMEDIATE")(first) // its check has passed, but it has not committed yet
      val second = Future(blocking(db.write(update("DELETE FROM target_domain_audience"))))
      awaitLockOrEnd(watcher, second)
      first.commit()
      val refused = Await.result(second, 30.seconds)
      assert(refused.left.exists(_.contains("target domain b has no resource or audience")), refused)
      assertEquals(count(watcher, "SELECT count(*) FROM target_domain_audience"), 1)
    }.get
  }

  database.test("a domain can be deleted with its names") { db =>
    assertEquals(db.write(insertDomain), Right(()))
    assertEquals(db.write(update("DELETE FROM target_domain")), Right(()))
  }

  database.test("the application's user can't write, and its queries have a time limit") { db =>
    Using.resource(db.dataSource.getConnection()) { connection =>
      val writes = List(
        "INSERT INTO registered_client (client_id, jwks_uri) VALUES ('mine', 'https://a.example/jwks')",
        "UPDATE registered_client SET disabled_at = NULL",
        "DELETE FROM trusted_domain",
        "UPDATE named_target_domain SET scopes = NULL",
        "INSERT INTO target_domain_audience (audience, domain_id) VALUES ('b', 'b')"
      )
      writes.foreach { sql =>
        val refused = intercept[SQLException](update(sql)(connection))
        assertEquals(refused.getSQLState, "42501", sql) // insufficient_privilege
      }
      val limited =
        "SELECT count(*) FROM pg_settings WHERE name LIKE '%\\_timeout' AND source = 'user' AND setting <> '0'"
      assertEquals(count(connection, limited), 3)
    }
  }
}
