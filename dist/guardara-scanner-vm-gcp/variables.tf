variable "project" {
  description = "The Google Cloud project whose VM disks it scans (the project connected to Guardara AI)"
  type        = string
}

variable "region" {
  description = "The region whose VM disks it scans, such as us-central1"
  type        = string
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{0,48}[a-z0-9]$", var.region))
    error_message = "region is a Google Cloud region such as us-central1."
  }
}

variable "registration_code" {
  description = "The one-time registration code from Guardara AI (account page, Scans, Scanner VM), starting with gsv_. Not needed to destroy."
  type        = string
  default     = ""
  sensitive   = true
  validation {
    condition     = var.registration_code == "" || can(regex("^gsv_[A-Za-z0-9_-]{32}$", var.registration_code))
    error_message = "registration_code is the gsv_ code from Guardara AI."
  }
}

variable "guardara_url" {
  description = "Guardara AI's address"
  type        = string
  default     = "https://www.guardara.ai"
  validation {
    condition     = can(regex("^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?$", var.guardara_url))
    error_message = "guardara_url is an https:// address with no path."
  }
}

variable "zone" {
  description = "The zone for the VM; empty picks the region's first available zone"
  type        = string
  default     = ""
}

variable "machine_type" {
  description = "The scanner VM's machine type. Google Cloud bills it to this project."
  type        = string
  default     = "e2-medium"
}
