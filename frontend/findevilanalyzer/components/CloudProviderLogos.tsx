export interface CloudLogoProps {
  className?: string;
}

/**
 * AWS Simple Storage Service (S3) bucket mark.
 */
export function AwsS3Logo({ className }: CloudLogoProps) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      aria-hidden="true"
      className={className}
    >
      {/* Bucket body */}
      <path
        d="M4.5 6.5L6.3 18.8C6.5 20.1 9.0 21 12 21C15.0 21 17.5 20.1 17.7 18.8L19.5 6.5H4.5Z"
        fill="#E25444"
      />
      {/* Left-to-right shading facet */}
      <path
        d="M12 6.5H19.5L17.7 18.8C17.5 20.1 15.0 21 12 21V6.5Z"
        fill="#C83E2F"
      />
      {/* Top rim ellipse */}
      <ellipse cx="12" cy="6.5" rx="7.5" ry="2.4" fill="#F28575" />
      <ellipse cx="12" cy="6.5" rx="5.6" ry="1.45" fill="#9E2A1E" />
      {/* Handle arc */}
      <path
        d="M7.5 6.2C7.5 3.9 9.5 2.4 12 2.4C14.5 2.4 16.5 3.9 16.5 6.2"
        stroke="#FF9900"
        strokeWidth="1.7"
        strokeLinecap="round"
      />
      {/* Front bucket band */}
      <path
        d="M5.6 12.2C7.5 13.3 9.7 13.8 12 13.8C14.3 13.8 16.5 13.3 18.4 12.2"
        stroke="#FFE0D9"
        strokeOpacity="0.85"
        strokeWidth="1.35"
        strokeLinecap="round"
      />
    </svg>
  );
}

/**
 * Oracle Cloud Infrastructure (OCI) stadium-pill brand mark.
 */
export function OracleCloudLogo({ className }: CloudLogoProps) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      aria-hidden="true"
      className={className}
    >
      <rect
        x="2.2"
        y="7.2"
        width="19.6"
        height="9.6"
        rx="4.8"
        stroke="#F80000"
        strokeWidth="2.8"
      />
      <rect
        x="2.2"
        y="7.2"
        width="19.6"
        height="9.6"
        rx="4.8"
        stroke="#FF4D3D"
        strokeOpacity="0.35"
        strokeWidth="0.9"
      />
    </svg>
  );
}

/**
 * Microsoft Azure faceted "A" brand mark.
 */
export function AzureBlobLogo({ className }: CloudLogoProps) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      aria-hidden="true"
      className={className}
    >
      {/* Left wing */}
      <path
        d="M10.4 3.5L3.3 19.6C3.0 20.2 3.5 20.8 4.1 20.8H8.3L13.1 9.8L10.4 3.5Z"
        fill="#50E6FF"
      />
      {/* Top-right main leg */}
      <path
        d="M10.4 3.5L16.3 16.9L11.6 18.8L20.1 20.8C20.7 20.9 21.1 20.3 20.8 19.7L13.8 4.1C13.5 3.6 12.9 3.5 12.4 3.5H10.4Z"
        fill="#0078D4"
      />
      {/* Lower bevel shadow */}
      <path
        d="M16.3 16.9L8.3 20.8H20.1L16.3 16.9Z"
        fill="#005BA1"
      />
    </svg>
  );
}

/**
 * Google Cloud four-color cloud brand mark.
 */
export function GcpStorageLogo({ className }: CloudLogoProps) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      aria-hidden="true"
      className={className}
    >
      {/* Red top arc */}
      <path
        d="M15.4 8.7A5.2 5.2 0 0 0 7.1 9.6L9.4 11.4A2.5 2.5 0 0 1 13.7 10.7L15.4 8.7Z"
        fill="#EA4335"
      />
      {/* Yellow left curve */}
      <path
        d="M7.1 9.6A4.5 4.5 0 0 0 6.8 18.5H9.4V15.8H7.2A1.9 1.9 0 0 1 7.2 12.0L9.4 11.4L7.1 9.6Z"
        fill="#FBBC05"
      />
      {/* Green bottom bar */}
      <path
        d="M7.1 18.5H16.6V15.8H7.1V18.5Z"
        fill="#34A853"
      />
      {/* Blue right cloud & upper lobe */}
      <path
        d="M15.4 8.7L13.7 10.7A2.6 2.6 0 0 1 15.1 12.6H16.5A2.1 2.1 0 0 1 16.5 16.8V18.5A4.6 4.6 0 0 0 17.3 9.4A5.2 5.2 0 0 0 15.4 8.7Z"
        fill="#4285F4"
      />
    </svg>
  );
}
