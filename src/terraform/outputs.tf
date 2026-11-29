# One line per instance: version, and whether it is public.
output "instances" {
  value = {
    for name, db in aws_db_instance.lab :
    name => "${db.engine_version_actual}  public=${db.publicly_accessible}  encrypted=${db.storage_encrypted}"
  }
}