output "instance" {
  description = "The scanner VM"
  value       = google_compute_instance.scanner.name
}

output "zone" {
  description = "Its zone; it scans the VM disks of this zone's region"
  value       = google_compute_instance.scanner.zone
}

output "service_account" {
  description = "The service account it scans as"
  value       = google_service_account.scanner.email
}
