import type { DetailFormatter } from './types';
import { FormatterRegistry, registryFormatter } from './registry';
import { defenderFormatter } from './defender';
import { evtxFormatter } from './evtx';
import { mftFormatter } from './mft';
import { prefetchFormatter } from './prefetch';
import { ualFormatter } from './ual';
import { powershellFormatter } from './powershell';
import { usnjrnlFormatter } from './usnjrnl';
import { shellbagsFormatter } from './shellbags';
import { lnkFormatter } from './lnk';
import { logfileFormatter } from './logfile';
import { browserActivityFormatter } from './browser_activity';
import { activitiesCacheFormatter } from './activities_cache';
import { mpEngineDbFormatter } from './mpenginedb';
import { memoryFormatter } from './memory';
import { iisFormatter } from './iis';
import { amcacheFormatter } from './amcache';
import { shimcacheFormatter } from './shimcache';
import { srumFormatter } from './srum';
import { jumplistFormatter } from './jumplist';

// Create singleton instance
export const formatters = new FormatterRegistry();

// Register formatters
formatters.registerArtifact('defender', defenderFormatter);
formatters.registerArtifact('evtx', evtxFormatter);
formatters.registerArtifact('mft', mftFormatter);
formatters.registerArtifact('prefetch', prefetchFormatter);
formatters.registerArtifact('useraccesslogging', ualFormatter);
formatters.registerArtifact('ual', ualFormatter);
formatters.registerArtifact('powershell', powershellFormatter);
formatters.registerArtifact('usnjrnl', usnjrnlFormatter);
formatters.registerArtifact('registry', registryFormatter as DetailFormatter);
formatters.registerArtifact('shellbags', shellbagsFormatter);
formatters.registerArtifact('lnk', lnkFormatter);
formatters.registerArtifact('logfile', logfileFormatter);
formatters.registerArtifact('browser_activity', browserActivityFormatter);
formatters.registerArtifact('activities_cache', activitiesCacheFormatter);
formatters.registerArtifact('mpenginedb', mpEngineDbFormatter);
formatters.registerArtifact('memory', memoryFormatter);
formatters.registerArtifact('iis', iisFormatter);
formatters.registerArtifact('amcache', amcacheFormatter);
formatters.registerArtifact('shimcache', shimcacheFormatter);
formatters.registerArtifact('srum', srumFormatter);
formatters.registerArtifact('jumplist', jumplistFormatter);

// Export types
export * from './types';
