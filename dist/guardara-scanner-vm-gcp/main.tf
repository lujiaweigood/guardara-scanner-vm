# Guardara scanner VM (github.com/lujiaweigood/guardara-scanner-vm) in a Google Cloud project:
# Guardara's disk scanner on one Compute Engine VM, with a service account and network of its
# own. It snapshots the region's VM disks, reads them there as its service account, and sends
# Guardara AI the results only. Run from Cloud Shell:
#
#   terraform init
#   terraform apply -var project=<project> -var region=<region> -var registration_code=<code>
#
# Applying again with a new registration code (Replace it in Guardara AI) replaces the VM.
# `terraform destroy -var project=<project> -var region=<region>` removes everything.

provider "google" {
  project = var.project
  region  = var.region
}

locals {
  name   = "guardara-scanner-vm"
  labels = { created-by = "guardara-scanner-vm" }
  zone   = var.zone != "" ? var.zone : data.google_compute_zones.up.names[0]
}

data "google_compute_zones" "up" {
  region = var.region
  status = "UP"
}

resource "google_project_service" "apis" {
  for_each           = toset(["compute.googleapis.com", "iam.googleapis.com", "cloudresourcemanager.googleapis.com"])
  service            = each.value
  disable_on_destroy = false
}

resource "google_service_account" "scanner" {
  account_id   = local.name
  display_name = "Guardara scanner VM"
  description  = "Scans this project's VM disks in place (github.com/lujiaweigood/guardara-scanner-vm)"
  depends_on   = [google_project_service.apis]
}

# Snapshot a VM's boot disk, make a temporary disk from it in the scanner's zone, attach it to the
# scanner read-only, and delete both (Guardara Sensor's deploy/gcp/disk-scanner-role.yaml). It
# cannot change or stop the scanned VMs. The last two lines let it see where a leaked service
# account key found on a disk leads.
resource "google_project_iam_custom_role" "scanner" {
  role_id     = "guardaraScannerVm"
  title       = "Guardara Scanner VM"
  description = "Lets the Guardara scanner VM snapshot this project's VM disks and read them in place"
  permissions = [
    "compute.instances.list",
    "compute.instances.get",
    "compute.disks.get",
    "compute.disks.createSnapshot",
    "compute.snapshots.create",
    "compute.snapshots.get",
    "compute.snapshots.list",
    "compute.snapshots.setLabels",
    "compute.snapshots.delete",
    "compute.snapshots.useReadOnly",
    "compute.disks.create",
    "compute.disks.list",
    "compute.disks.setLabels",
    "compute.disks.use",
    "compute.disks.useReadOnly",
    "compute.disks.delete",
    "compute.instances.attachDisk",
    "compute.instances.detachDisk",
    "compute.globalOperations.get",
    "compute.zoneOperations.get",
    "iam.serviceAccountKeys.get",
    "resourcemanager.projects.getIamPolicy",
  ]
  depends_on = [google_project_service.apis]
}

resource "google_project_iam_member" "scanner" {
  project = var.project
  role    = google_project_iam_custom_role.scanner.id
  member  = "serviceAccount:${google_service_account.scanner.email}"
}

# A network of its own. Google Cloud allows no inbound traffic unless a rule does; these rules
# also keep outbound traffic to HTTPS (Guardara AI, Google APIs) and HTTP (Ubuntu's updates).
resource "google_compute_network" "scanner" {
  name                    = local.name
  auto_create_subnetworks = false
  depends_on              = [google_project_service.apis]
}

resource "google_compute_subnetwork" "scanner" {
  name                     = local.name
  region                   = var.region
  network                  = google_compute_network.scanner.id
  ip_cidr_range            = "10.248.0.0/26"
  private_ip_google_access = true
}

resource "google_compute_firewall" "web_out" {
  name               = "${local.name}-web-out"
  network            = google_compute_network.scanner.id
  direction          = "EGRESS"
  priority           = 1000
  destination_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "tcp"
    ports    = ["443", "80"]
  }
}

resource "google_compute_firewall" "deny_other_out" {
  name               = "${local.name}-deny-other-out"
  network            = google_compute_network.scanner.id
  direction          = "EGRESS"
  priority           = 65000
  destination_ranges = ["0.0.0.0/0"]
  deny {
    protocol = "all"
  }
}

resource "google_compute_instance" "scanner" {
  name         = local.name
  machine_type = var.machine_type
  zone         = local.zone
  labels       = local.labels

  boot_disk {
    initialize_params {
      image = "ubuntu-os-cloud/ubuntu-2404-lts-amd64"
      size  = 30
      type  = "pd-balanced"
    }
  }

  network_interface {
    subnetwork = google_compute_subnetwork.scanner.id
    access_config {} # an external address for outbound traffic; the firewall lets nothing in
  }

  service_account {
    email  = google_service_account.scanner.email
    scopes = ["cloud-platform"]
  }

  shielded_instance_config {
    enable_secure_boot          = true
    enable_vtpm                 = true
    enable_integrity_monitoring = true
  }

  metadata = {
    block-project-ssh-keys = "true"
    enable-oslogin         = "TRUE"
  }

  # Runs at every boot; setup.sh registers once per code (its log: journalctl -u google-startup-scripts).
  # A new code changes the script, which replaces the VM.
  metadata_startup_script = join("", [
    "#!/bin/bash\n",
    "GUARDARA_CLOUD=gcp\n",
    "GUARDARA_URL='${var.guardara_url}'\n",
    "GUARDARA_REGISTRATION_CODE='${var.registration_code}'\n",
    file("${path.module}/setup.sh"),
  ])

  lifecycle {
    precondition {
      condition     = var.registration_code != ""
      error_message = "Set registration_code to the one-time code from Guardara AI (account page, Scans, Scanner VM)."
    }
  }

  depends_on = [google_project_iam_member.scanner]
}
