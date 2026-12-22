/** OCI commercial regions where Object Storage is available. */

export interface OracleOssRegionOption {
  value: string;
  label: string;
}

export const ORACLE_OSS_REGIONS: OracleOssRegionOption[] = [
  { value: "us-phoenix-1", label: "US West (Phoenix) — us-phoenix-1" },
  { value: "us-ashburn-1", label: "US East (Ashburn) — us-ashburn-1" },
  { value: "us-sanjose-1", label: "US West (San Jose) — us-sanjose-1" },
  { value: "us-chicago-1", label: "US Midwest (Chicago) — us-chicago-1" },
  { value: "ca-toronto-1", label: "Canada Southeast (Toronto) — ca-toronto-1" },
  { value: "ca-montreal-1", label: "Canada Southeast (Montreal) — ca-montreal-1" },
  { value: "mx-monterrey-1", label: "Mexico Northeast (Monterrey) — mx-monterrey-1" },
  { value: "mx-queretaro-1", label: "Mexico Central (Querétaro) — mx-queretaro-1" },
  { value: "sa-saopaulo-1", label: "Brazil East (São Paulo) — sa-saopaulo-1" },
  { value: "sa-vinhedo-1", label: "Brazil Southeast (Vinhedo) — sa-vinhedo-1" },
  { value: "sa-santiago-1", label: "Chile West (Santiago) — sa-santiago-1" },
  { value: "uk-london-1", label: "UK South (London) — uk-london-1" },
  { value: "uk-cardiff-1", label: "UK West (Cardiff) — uk-cardiff-1" },
  { value: "eu-frankfurt-1", label: "Germany Central (Frankfurt) — eu-frankfurt-1" },
  { value: "eu-amsterdam-1", label: "Netherlands Northwest (Amsterdam) — eu-amsterdam-1" },
  { value: "eu-paris-1", label: "France Central (Paris) — eu-paris-1" },
  { value: "eu-madrid-1", label: "Spain Central (Madrid) — eu-madrid-1" },
  { value: "eu-marseille-1", label: "France South (Marseille) — eu-marseille-1" },
  { value: "eu-milan-1", label: "Italy Northwest (Milan) — eu-milan-1" },
  { value: "eu-stockholm-1", label: "Sweden Central (Stockholm) — eu-stockholm-1" },
  { value: "eu-zurich-1", label: "Switzerland North (Zurich) — eu-zurich-1" },
  { value: "il-jerusalem-1", label: "Israel Central (Jerusalem) — il-jerusalem-1" },
  { value: "me-dubai-1", label: "UAE East (Dubai) — me-dubai-1" },
  { value: "me-abudhabi-1", label: "UAE Central (Abu Dhabi) — me-abudhabi-1" },
  { value: "me-jeddah-1", label: "Saudi Arabia West (Jeddah) — me-jeddah-1" },
  { value: "af-johannesburg-1", label: "South Africa Central (Johannesburg) — af-johannesburg-1" },
  { value: "ap-tokyo-1", label: "Japan East (Tokyo) — ap-tokyo-1" },
  { value: "ap-osaka-1", label: "Japan Central (Osaka) — ap-osaka-1" },
  { value: "ap-seoul-1", label: "South Korea Central (Seoul) — ap-seoul-1" },
  { value: "ap-sydney-1", label: "Australia East (Sydney) — ap-sydney-1" },
  { value: "ap-melbourne-1", label: "Australia Southeast (Melbourne) — ap-melbourne-1" },
  { value: "ap-mumbai-1", label: "India West (Mumbai) — ap-mumbai-1" },
  { value: "ap-hyderabad-1", label: "India South (Hyderabad) — ap-hyderabad-1" },
  { value: "ap-singapore-1", label: "Singapore (Singapore) — ap-singapore-1" },
  { value: "ap-singapore-2", label: "Singapore (Singapore 2) — ap-singapore-2" },
  { value: "ap-chiyoda-1", label: "Japan East (Chiyoda) — ap-chiyoda-1" },
];

export const ORACLE_OSS_REGION_VALUES = new Set(ORACLE_OSS_REGIONS.map((r) => r.value));
