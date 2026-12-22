export interface SecurityToolLogoProps {
  className?: string;
}

/**
 * CrowdStrike Falcon crest mark.
 */
export function CrowdStrikeLogo({ className }: SecurityToolLogoProps) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      aria-hidden="true"
      className={className}
    >
      {/* Outer swooping falcon wing */}
      <path
        d="M3.2 8.2C7.4 5.2 13.5 4.4 20.6 6.2C17.2 7.5 14.8 9.2 13.2 11.4L17.6 11.8C14.7 13.9 12.1 16.5 9.8 20.3C9.9 16.9 9.1 14.3 7.2 12.6L3.2 8.2Z"
        fill="#E01F3D"
      />
      {/* Inner talon highlight */}
      <path
        d="M9.6 10.6C12.1 8.8 15.2 7.4 18.8 6.8C15.9 8.2 13.9 9.8 12.4 11.7L9.6 10.6Z"
        fill="#FF5C75"
      />
    </svg>
  );
}

/**
 * SentinelOne faceted purple prism mark.
 */
export function SentinelOneLogo({ className }: SecurityToolLogoProps) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      aria-hidden="true"
      className={className}
    >
      {/* Left vertical bar */}
      <path d="M4.5 7.5L7.6 5.6V18.4L4.5 16.5V7.5Z" fill="#A855F7" />
      {/* Center tall spire */}
      <path d="M10.3 3.4L13.7 2.2V21.8L10.3 20.6V3.4Z" fill="#7C3AED" />
      {/* Right vertical bar */}
      <path d="M16.4 5.6L19.5 7.5V16.5L16.4 18.4V5.6Z" fill="#C084FC" />
    </svg>
  );
}

/**
 * Velociraptor DFIR stylized crest mark.
 */
export function VelociraptorLogo({ className }: SecurityToolLogoProps) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      aria-hidden="true"
      className={className}
    >
      <circle cx="12" cy="12" r="9.5" fill="#064E3B" stroke="#10B981" strokeWidth="1.5" />
      {/* Stylized raptor head/claw */}
      <path
        d="M7.2 15.8C7.6 11.4 10.1 7.6 14.8 6.4C15.8 6.1 16.8 6.3 17.5 6.9L14.5 9.2L17.4 10.2C15.4 12.1 13.7 13.3 11.4 13.9L13.4 16.8C11.1 17.2 9.0 16.8 7.2 15.8Z"
        fill="#34D399"
      />
      <circle cx="13.9" cy="8.2" r="0.9" fill="#064E3B" />
    </svg>
  );
}

/**
 * VirusTotal angled chevron-flag mark.
 */
/**
 * GreyNoise signal-wave mark.
 */
export function GreyNoiseLogo({ className }: SecurityToolLogoProps) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      aria-hidden="true"
      className={className}
    >
      <circle cx="12" cy="12" r="9" fill="#1F2937" />
      <path
        d="M6.5 12C7.8 9.2 10.5 7.5 13.8 7.8C15.4 7.9 16.8 8.5 17.8 9.5"
        stroke="#34D399"
        strokeWidth="2"
        strokeLinecap="round"
      />
      <path
        d="M7.8 14.2C9.5 16.8 12.2 18 15.2 17.2"
        stroke="#60A5FA"
        strokeWidth="2"
        strokeLinecap="round"
      />
      <circle cx="12" cy="12" r="1.6" fill="#FBBF24" />
    </svg>
  );
}

export function VirusTotalLogo({ className }: SecurityToolLogoProps) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      aria-hidden="true"
      className={className}
    >
      <path
        d="M4.2 5.2H19.8V18.8H4.2L10.6 12L4.2 5.2Z"
        fill="#394EFF"
      />
      <path
        d="M8.5 7.4H17.6V16.6H8.5L12.8 12L8.5 7.4Z"
        fill="#60A5FA"
        fillOpacity="0.45"
      />
      <path
        d="M4.2 5.2H19.8V18.8H4.2L10.6 12L4.2 5.2Z"
        stroke="#93C5FD"
        strokeWidth="1.2"
        strokeLinejoin="round"
      />
    </svg>
  );
}

/**
 * Microsoft Defender shield with 4-pane accent.
 */
export function MicrosoftDefenderLogo({ className }: SecurityToolLogoProps) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      aria-hidden="true"
      className={className}
    >
      <path
        d="M12 2.8L4.5 5.9V11.6C4.5 16.3 7.7 20.1 12 21.5C16.3 20.1 19.5 16.3 19.5 11.6V5.9L12 2.8Z"
        fill="#0078D4"
      />
      <path
        d="M12 2.8V21.5C16.3 20.1 19.5 16.3 19.5 11.6V5.9L12 2.8Z"
        fill="#005BA1"
      />
      <rect x="8.3" y="8.2" width="3.2" height="3.2" rx="0.4" fill="#50E6FF" />
      <rect x="12.5" y="8.2" width="3.2" height="3.2" rx="0.4" fill="#9CEBFF" />
      <rect x="8.3" y="12.4" width="3.2" height="3.2" rx="0.4" fill="#9CEBFF" />
      <rect x="12.5" y="12.4" width="3.2" height="3.2" rx="0.4" fill="#50E6FF" />
    </svg>
  );
}

/**
 * Carbon Black hexagonal shield mark.
 */
export function CarbonBlackLogo({ className }: SecurityToolLogoProps) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      aria-hidden="true"
      className={className}
    >
      <path
        d="M12 2.6L20 7.2V16.8L12 21.4L4 16.8V7.2L12 2.6Z"
        fill="#0EA5E9"
        fillOpacity="0.2"
        stroke="#38BDF8"
        strokeWidth="1.8"
        strokeLinejoin="round"
      />
      <path
        d="M14.8 9.2A3.8 3.8 0 1 0 14.8 14.8"
        stroke="#38BDF8"
        strokeWidth="2.2"
        strokeLinecap="round"
      />
    </svg>
  );
}

/**
 * Palo Alto Cortex XDR geometric twin-chevron mark.
 */
export function CortexXdrLogo({ className }: SecurityToolLogoProps) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      aria-hidden="true"
      className={className}
    >
      <path
        d="M4.2 12L10.5 4.8L13.2 7.5L8.9 12L13.2 16.5L10.5 19.2L4.2 12Z"
        fill="#00CC66"
      />
      <path
        d="M19.8 12L13.5 19.2L10.8 16.5L15.1 12L10.8 7.5L13.5 4.8L19.8 12Z"
        fill="#FA582D"
      />
    </svg>
  );
}
