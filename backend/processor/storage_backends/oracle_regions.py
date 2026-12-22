"""Allowed OCI Object Storage region codes for organization storage configuration."""

OCI_OBJECT_STORAGE_REGIONS = frozenset(
    {
        "af-johannesburg-1",
        "ap-chiyoda-1",
        "ap-hyderabad-1",
        "ap-melbourne-1",
        "ap-mumbai-1",
        "ap-osaka-1",
        "ap-seoul-1",
        "ap-singapore-1",
        "ap-singapore-2",
        "ap-sydney-1",
        "ap-tokyo-1",
        "ca-montreal-1",
        "ca-toronto-1",
        "eu-amsterdam-1",
        "eu-frankfurt-1",
        "eu-madrid-1",
        "eu-marseille-1",
        "eu-milan-1",
        "eu-paris-1",
        "eu-stockholm-1",
        "eu-zurich-1",
        "il-jerusalem-1",
        "me-abudhabi-1",
        "me-dubai-1",
        "me-jeddah-1",
        "mx-monterrey-1",
        "mx-queretaro-1",
        "sa-saopaulo-1",
        "sa-santiago-1",
        "sa-vinhedo-1",
        "uk-cardiff-1",
        "uk-london-1",
        "us-ashburn-1",
        "us-chicago-1",
        "us-phoenix-1",
        "us-sanjose-1",
    }
)


def is_valid_oci_region(region: str) -> bool:
    return region in OCI_OBJECT_STORAGE_REGIONS
