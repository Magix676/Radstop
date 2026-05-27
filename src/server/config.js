import dotenv from 'dotenv';

dotenv.config();

function getEnv(keys, fallback = undefined) {
  for (const key of keys) {
    const value = process.env[key];
    if (value !== undefined && value !== '') {
      return value;
    }
  }

  return fallback;
}

function getNumber(keys, fallback) {
  const value = Number(getEnv(keys, fallback));
  return Number.isFinite(value) ? value : fallback;
}

function getBoolean(keys, fallback) {
  const value = getEnv(keys);
  if (value === undefined) {
    return fallback;
  }

  return value !== 'false';
}

function trimTrailingSlash(value) {
  return value.replace(/\/+$/, '');
}

const authTable = getEnv(['authtable', 'AUTH_TABLE'], 'users');
const authUsernameColumn = getEnv(['authusernamecolumn', 'AUTH_USERNAME_COLUMN'], 'username');
const authPasswordColumn = getEnv(['authpasswordcolumn', 'AUTH_PASSWORD_COLUMN'], 'password');
const authPasswordHashColumn = getEnv(['authpasswordhashcolumn', 'AUTH_PASSWORD_HASH_COLUMN'], 'password_hash');
const authPasswordMode = getEnv(['authpasswordmode', 'AUTH_PASSWORD_MODE'], 'auto');
const authQuery = getEnv(
  ['authquery', 'AUTH_QUERY'],
  `SELECT * FROM ${authTable} WHERE ${authUsernameColumn} = $1 LIMIT 1`
);

const dataTable = getEnv(['datatable', 'DATA_TABLE'], 'image_records');
const dataSortColumn = getEnv(['datasortcolumn', 'DATA_SORT_COLUMN'], 'captured_at');
const dataLimit = getNumber(['datalimit', 'DATA_LIMIT'], 25);
const dataQuery = getEnv(
  ['dataquery', 'DATA_QUERY'],
  `SELECT * FROM ${dataTable} ORDER BY ${dataSortColumn} DESC LIMIT ${dataLimit}`
);

export const serverConfig = {
  port: getNumber(['port', 'PORT'], 3001),
  authDatabaseUrl: getEnv(['authdatabaseurl', 'AUTH_DATABASE_URL', 'DATABASE_URL']),
  dataDatabaseUrl: getEnv(['datadatabaseurl', 'DATA_DATABASE_URL']),
  authRealm: getEnv(['authrealm', 'AUTH_REALM'], 'Radstop'),
  authTable,
  authUsernameColumn,
  authPasswordColumn,
  authPasswordHashColumn,
  authPasswordMode,
  authQuery,
  dataTable,
  dataSortColumn,
  dataLimit,
  dataQuery,
  externalApiBaseUrl: trimTrailingSlash(getEnv(['externalapibaseurl', 'EXTERNAL_API_BASE_URL'], 'https://api.epicquest.live')),
  externalApiPath: getEnv(['externalapipath', 'EXTERNAL_API_PATH'], '/'),
  imageBaseUrl: trimTrailingSlash(getEnv(['imagebaseurl', 'IMAGE_BASE_URL'], 'https://img.radie.app')),
  radieBaseUrl: trimTrailingSlash(getEnv(['radiebaseurl', 'RADIE_BASE_URL'], 'https://radie.app')),
  launcherBaseUrl: trimTrailingSlash(getEnv(['launcherbaseurl', 'LAUNCHER_BASE_URL'], 'https://launcher.radie.app')),
  accountBaseUrl: trimTrailingSlash(getEnv(['accountbaseurl', 'ACCOUNT_BASE_URL'], 'https://accounts.epicquest.live/account')),
  enableNsfwjs: getBoolean(['enablensfwjs', 'ENABLE_NSFWJS'], true),
  nsfwThreshold: getNumber(['nsfwthreshold', 'NSFW_THRESHOLD'], 0.4),
  dataSyncIntervalMs: getNumber(['datasyncintervalms', 'DATA_SYNC_INTERVAL_MS'], 60000),
  dataSyncEnabled: getBoolean(['datasyncenabled', 'DATA_SYNC_ENABLED'], true),
  dataSyncOnStart: getBoolean(['datasynconstart', 'datasyncstart', 'DATA_SYNC_ON_START'], true),
  searchQueryLimit: getNumber(['searchquerylimit', 'searchquery', 'SEARCH_QUERY_LIMIT'], 200)
};
