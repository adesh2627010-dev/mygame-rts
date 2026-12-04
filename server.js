const http = require('http');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const security = require('./security'); // all hardening lives in security.js (headers/CSP, TLS, rate limits, bans, WS origin check, chat sanitising)
const { WebSocketServer } = require('ws');
const PORT = process.env.PORT || 3000;

// ================= CONFIG: balance/size badalna ho to sirf yahan =================
const N = 900, STRIDE = 1200;
const TILE = 40, MAPPX = N * TILE, DT = 1 / 30;
const TYPES = {
  scout: { at: 'home', spot: true, groupMax: 12, cost: 60, time: 2, hp: 60, speed: 320, accel: 1050, brake: 1550, turn: 5.6, grip: 9.5, turretTurn: 9, turret: true, r: 12, mass: 1, dmg: 6, range: 200, cd: 0.4, vision: 420 },
  // Tank: hull aur turret alag. turret: true => turret target ki taraf khud ghoomta hai, hull nahi ghoomta; goli tabhi chalti hai jab barrel target par aa jaye (fireTol rad).
  // Target na ho to turret turretReturnDelay sec tak last direction (world mein stabilised) par rukta hai, phir turretReturnTurn rad/s se wapas hull ke aage aa jata hai.
  // In numbers ko assets/units/tank/tank.json ke "gameplay" section se override kiya ja sakta hai (neeche loader).
  tank:  { at: 'home', cost: 120, time: 4, hp: 160, speed: 150, accel: 390, brake: 680, turn: 2.35, grip: 7.2, r: 16, mass: 2.5, dmg: 20, range: 280, cd: 4, vision: 330, formation: true, groupMax: 27, turret: true, turretTurn: 3.4, turretReturnTurn: 1.7, turretReturnDelay: 2.5, fireTol: 0.05, muzzle: 44 },
  // Anti-Air Tank: SIRF air units (heli/jet) par fire karta hai, ground unit/base par nahi. Normal tank/scout air par fire nahi kar sakte.
  // formation + groupMax 27: tank ki tarah group leader ko follow karta hai. Balance yahan badlo: dmg, cd (reload sec), range.
  // Anti-Air Tank (anti_air_tank.glb): 2 barrel, lambi range, lagatar burst fire. burst = itne sec lagatar fire, phir reload = itne sec ruk ke reload.
  // cd = do goli ke beech ka gap (sec). shellSpeed + lead: target ki speed ke hisaab se aage ka point maarta hai. Numbers assets/units/aatank/aatank.json 'gameplay' se override hote hain.
  aatank: { at: 'home', label: 'Anti-Air Tank', aa: true, spotAir: true, formation: true, groupMax: 7, cost: 150, time: 5, hp: 140, speed: 150, accel: 390, brake: 680, turn: 2.35, grip: 7.2, r: 16, mass: 2.5, dmg: 2.5, range: 560, cd: 0.09, vision: 950, turret: true, turretTurn: 5.2, turretReturnTurn: 1.7, turretReturnDelay: 2.5, fireTol: 0.05, muzzle: 34, burst: 10, reload: 2, shellSpeed: 1100, lead: true, barrelSep: 10, spread: 0.012 },
  // Rocket Launcher (rocket_launcher.glb): hull + turret(rack) alag 144-frame. Turret har direction me ghoomta hai. hitAll: true => ground, air aur base SAB par fire karta hai.
  // rocket: true => ek volley me 'salvo' rockets (rocketGap sec ke gap par), cd = volley reload. Numbers assets/units/rocketlauncher/rocketlauncher.json 'gameplay' se override hote hain.
  rocketlauncher: { at: 'home', label: 'Rocket Launcher', hitAll: true, rocket: true, spotAir: true, formation: true, groupMax: 9, cost: 200, time: 8, hp: 150, speed: 130, accel: 380, brake: 680, turn: 2.2, grip: 7.2, r: 17, mass: 2.8, dmg: 14, range: 520, cd: 7, vision: 700, turret: true, turretTurn: 3.0, turretReturnTurn: 1.7, turretReturnDelay: 2.5, fireTol: 0.06, muzzle: 26, salvo: 6, rocketGap: 0.11, shellSpeed: 560, lead: true, spread: 0.035 },
  heli:  { at: 'heli', fly: true, spot: true, formation: true, groupMax: 12, cost: 2, time: 0, hp: 110, speed: 500, accel: 720, brake: 760, turn: 4.2, r: 19, mass: 1.2, dmg: 9, range: 230, cd: 0.5, vision: 450 },
  mi24:  { at: 'heli', label: 'Mi 24 Hind', fly: true, spot: true, formation: true, groupMax: 3, cost: 750, time: 18, hp: 260, speed: 420, accel: 620, brake: 700, turn: 3.2, r: 26, mass: 3.0, dmg: 28, range: 300, cd: 0.55, vision: 500, spriteWidth: 190, rotorScale: 1.0, selectRadius: 88, visualLift: 58 },
  // HAL Prachand (Prachand.glb): light attack helicopter, Heli Base se train hota hai. Sprites: assets/units/prachand/ (spriteWidth = rotor disc ka screen diameter px)
  prachand: { at: 'heli', label: 'HAL Prachand', fly: true, spot: true, formation: true, groupMax: 4, cost: 600, time: 14, hp: 230, speed: 450, accel: 650, brake: 720, turn: 3.5, r: 24, mass: 2.4, dmg: 24, range: 290, cd: 0.5, vision: 490, spriteWidth: 165, rotorScale: 1.0, selectRadius: 80, visualLift: 56 },
  p188:  { at: 'heli', label: 'P 188', fly: true, spot: true, formation: true, groupMax: 4, cost: 450, time: 12, hp: 190, speed: 460, accel: 660, brake: 730, turn: 3.6, r: 22, mass: 2.0, dmg: 20, range: 270, cd: 0.5, vision: 470, spriteScale: 0.8, selectRadius: 70, visualLift: 54 },
  // Jet Fighter: sirf Air Base se train hota hai. speed = max speed, turn = max yaw rate (rad/s), dmg = har goli ka damage (2 goli per volley)
  jet:   { at: 'air', label: 'Jet Fighter', fly: true, jet: true, spot: true, groupMax: 1, cost: 8, time: 120, hp: 200, speed: 8020, accel: 300, brake: 350, turn: 2.1, r: 22, mass: 2.2, dmg: 12, range: 340, cd: 0.09, vision: 520, spriteScale: 0.5, selectRadius: 70, visualLift: 50 },
  // F-16 Falcon (jet2): Air Base se train hota hai, jet ki tarah hi flight/attack AI use karta hai (jet: true). sprite = client ka sprite set (assets/units/jet2/f16-*.png)
  jet2:  { at: 'air', label: 'F-16 Falcon', sprite: 'f16', fly: true, jet: true, spot: true, groupMax: 1, cost: 8, time: 360, hp: 200, speed: 8020, accel: 300, brake: 350, turn: 2.1, r: 22, mass: 2.2, dmg: 12, range: 340, cd: 0.09, vision: 520, spriteScale: 0.5, selectRadius: 70, visualLift: 50 },
  // Stealth Jet (flying-wing bomber): jet flight AI + STEALTH system (neeche STEALTH config). Cloaked rehta hai jab tak: fire kare / hit ho / enemy detector paas aaye.
  // Glass cannon: hp kam, first-strike (ambush) damage zyada. sprite = assets/units/stealth/stealth-*.png (72 frames, 5 deg step)
  stealth: { at: 'air', label: 'Stealth Jet', sprite: 'stealth', fly: true, jet: true, stealth: true, spot: true, groupMax: 1, cost: 8, time: 600, hp: 150, speed: 8020, accel: 260, brake: 330, turn: 1.6, r: 24, mass: 2.6, dmg: 16, range: 380, cd: 0.14, vision: 560, detect: 150, spriteScale: 0.55, selectRadius: 75, visualLift: 50 },
  // APC (Ural 6x6): wheeled: true => 6 tyre wali real vehicle physics (neeche APC_PHYS, numbers assets/units/apc/apc.json se). wpRadius = path waypoint itne px paas aaye to agla waypoint
  // (gaadi ka turning circle bada hai), stopDist = final target par itni door se dheemi hona shuru (brake distance). turnFirst ab sirf purane (non-wheeled) physics ke liye hai.
  // S-400 (TEL 8x8, s400.glb): wheeled: true => 8 tyre real vehicle physics (S400_PHYS, assets/units/s400/s400.json). sam: true => launcher pehle 90 deg uthta hai (el 0..1), phir SAM missiles.
  // aa: true => sirf air units par fire (hitAll: true kar do to ground/base par bhi). vision 1300 = kisi bhi unit se zyada. Numbers s400.json 'gameplay' se override hote hain.
  s400:  { at: 'home', label: 'S-400 SAM', aa: true, sam: true, spot: true, wheeled: true, formation: true, groupMax: 4, cost: 260, time: 14, hp: 220, speed: 140, accel: 380, brake: 680, turn: 2.0, grip: 7.0, r: 22, mass: 6, dmg: 20, range: 900, cd: 7, vision: 1300, wpRadius: 50, stopDist: 150, selectRadius: 46,
           salvo: 2, salvoGap: 0.7, raiseSec: 1.6, lowerSec: 1.4, lowerDelay: 2.5, samStill: 30, samMul: 2.2, samSpeed0: 260, samSpeedMax: 900, samAccel: 600, samTurn: 4.2, samLife: 4.5, samZ: 40, muzzleFwd: -34.5 },
  apc:   { at: 'home', capture: true, captureOnly: true, groupable: false, cost: 140, time: 5, hp: 120, speed: 270, accel: 700, brake: 1000, turn: 3.8, grip: 7.5, r: 14, mass: 1.7, dmg: 0, range: 0, cd: 999, vision: 320, wheeled: true, wpRadius: 44, stopDist: 200, turnFirst: 0.12 }
};
// ================= GROUND PHYSICS CONFIG =================
// Ground units ab real vehicle model use karte hain: velocity world-vector hai (heading par snap nahi hoti).
// Forward direction mein engine/brake, sideways (lateral) direction mein TYPES[..].grip * gripScale se friction.
// Isliye turn par thoda drift, collision/shell-hit ka impulse persist karta hai aur dheere decay hota hai.
const PHYS = {
  gripScale: 2.2,      // lateral grip multiplier (bada = chipka hua, chhota = zyada drift/slide)
  driftLoss: 0.5,     // tez speed + hard steering par grip kitna kam ho (0 = kabhi nahi, 1 = bilkul chhoot jaye)
  stickSpeed: 3,       // itni se kam sideways speed (px/s) seedha 0 (static friction)
  parkSpeed: 6,        // order nahi + speed isse kam => parking brake, gaadi puri ruk jaye
  maxSpeedMul: 1.5,    // collision/knock se bhi speed T.speed * ye se zyada nahi
  restitution: 0.32,   // ground units ke beech bounce (0 = chipak jaye, 1 = perfect bounce)
  contactFriction: 0.35, // collision mein hull-hull friction (glancing hit par spin deta hai)
  yawGain: 0.1,        // collision se kitna spin (rad/s) mile
  yawDamp: 6.0,        // spin kitni jaldi khatam ho
  maxYaw: 1.4,         // max spin (rad/s)
  slop: 0.6,           // itna overlap ignore (jitter nahi)
  pushPct: 0.45,       // overlap ka kitna hissa har tick sudharna
  maxPush: 3.5,        // ek tick mein max position correction (px) => teleport-slide nahi
  wallBounce: 0.18,    // deewar/pani se takrane par normal velocity ka kitna hissa wapas
  wallFriction: 0.9    // deewar ke saath ragadte waqt tangential speed ka bacha hua hissa per tick
};
const BASE = { hp: 15000, defenseHp: 1800, r: 150, maxQueue: 5, vision: 520 };
// ================= ECONOMY =================
// Titanium = PREMIUM currency (unit train/upgrade ke liye use nahi hota; sirf jama hota hai, aage premium features ke liye).
// Units ab 3 resources se train hote hain: concrete, steel, aluminium. Fuel bhi banta/jama hota hai par unit cost me nahi lagta.
const RES_KEYS = ['concrete', 'steel', 'aluminium', 'fuel'];
const ECON = {
  startRes: { concrete: 300000, steel: 300000, aluminium: 300000, fuel: 10000 },
  startTitanium: 100, // Gold (test ke liye 100)
  baseRate: 1,       // har resource building ka level 0 par production (per second)
  perLevel: 100.5      // har level par extra production (per second): rate = baseRate + perLevel * level
};
// Unit cost: { concrete, steel, aluminium }. (heli aur jet ka cost abhi test ke liye bahut kam rakha hai, pehle jaisa)
const UNIT_COST = {
  scout: { concrete: 20, steel: 20, aluminium: 20 },
  tank:  { concrete: 60, steel: 50, aluminium: 10 },
  aatank: { concrete: 70, steel: 60, aluminium: 40 },
  rocketlauncher: { concrete: 80, steel: 90, aluminium: 60 },
  apc:   { concrete: 60, steel: 50, aluminium: 30 },
  s400:  { concrete: 120, steel: 150, aluminium: 120 },
  heli:  { concrete: 100, steel: 120, aluminium: 150 },
  mi24:  { concrete: 100, steel: 250, aluminium: 400 },
  prachand: { concrete: 80, steel: 200, aluminium: 320 },
  p188:  { concrete: 50, steel: 150, aluminium: 250 },
  jet:   { concrete: 200, steel: 300, aluminium: 350 },
  jet2:  { concrete: 2000, steel: 3000, aluminium: 3500 },
  stealth: { concrete: 600000, steel: 800000, aluminium: 100000 } // test ke liye kam; real game mein badha do
};
for (const k in TYPES) TYPES[k].res = UNIT_COST[k] || { concrete: 0, steel: 0, aluminium: 0 };
// ================= MILITARY CAP + UNIT INFO (hover panel) =================
const MIL_CAP = 1000; // saare units (+ training queue) ka military total isse zyada nahi ho sakta
const UNIT_MIL = { scout: 5, tank: 20, aatank: 20, rocketlauncher: 25, s400: 40, apc: 10, heli: 10, mi24: 30, prachand: 28, p188: 25, jet: 30, jet2: 30, stealth: 30 };
const UNIT_DESC = {
  scout: 'Very fast light scout. Weak armor, good for spotting.',
  tank: 'Main battle tank. Average armor and armament.',
  aatank: 'Anti-air tank. Only attacks air units, long range, burst fire.',
  rocketlauncher: 'Rocket launcher. Fires rocket volleys at ground, air and bases. Turret rotates 360 degrees.',
  s400: 'S-400 SAM launcher (8x8). Raises its launcher 90 degrees, then fires homing missiles at air units only. Huge vision and range.',
  apc: 'Wheeled truck. Captures neutral and weakened enemy bases (consumed).',
  heli: 'Light attack helicopter. Trains at the Heli Base.',
  mi24: 'Heavy armored attack helicopter.',
  prachand: 'HAL Prachand light attack helicopter. Agile and fast-firing, with both rotors animated. Trains at the Heli Base.',
  p188: 'Fast medium attack helicopter.',
  jet: 'Fighter jet. Trains at the Air Base.',
  jet2: 'F-16 Falcon fighter. Trains at the Air Base.',
  stealth: 'Stealth bomber. Cloaked until it fires or gets detected.'
};
for (const k in TYPES) { TYPES[k].mil = UNIT_MIL[k] || 10; TYPES[k].desc = UNIT_DESC[k] || ''; }
function militaryUsed(p) {
  let m = 0;
  for (const o of Object.values(units)) if (o.owner === p.id && o.hp > 0) m += (TYPES[o.type] && TYPES[o.type].mil) || 0;
  for (const q of p.queue) m += (TYPES[q.type] && TYPES[q.type].mil) || 0;
  return m;
}
// ================= TEMPORARY PRODUCTION BOOST (Gold) =================
// Ek base ka ek resource ACCEL.mult x tez banta hai 1 ya 15 ghante (real time) tak. Roz ek baar 1h Steel free.
const ACCEL = { mult: 3, costs: { 1: { concrete: 1, steel: 2, aluminium: 3, fuel: 4 }, 15: { concrete: 15, steel: 30, aluminium: 45, fuel: 60 } } };
const MAP_ID = process.env.MAP_ID || String(1000 + Math.floor(Math.random() * 9000));
// ================= TANK TURRET CONFIG: assets/units/tank/tank.json -> "gameplay" =================
// turretTurn (rad/s, aim), turretReturnTurn (rad/s, wapas aage), turretReturnDelay (sec), fireTolerance (rad), muzzleDist (world px). JSON badalne ke baad server restart karo.
(function loadTankPackCfg() {
  try {
    const j = JSON.parse(fs.readFileSync(path.join(__dirname, 'assets', 'units', 'tank', 'tank.json'), 'utf8').replace(/^\uFEFF/, ''));
    const g = (j && j.gameplay) || {}, T = TYPES.tank;
    const map = { turretTurn: 'turretTurn', turretReturnTurn: 'turretReturnTurn', turretReturnDelay: 'turretReturnDelay', fireTolerance: 'fireTol', muzzleDist: 'muzzle' };
    for (const k in map) if (Number.isFinite(g[k])) T[map[k]] = g[k];
  } catch (e) { console.warn('[tank] assets/units/tank/tank.json nahi mili ya galat hai -> default turret settings use ho rahe hain (' + e.message + ')'); }
})();
// ================= ANTI-AIR TANK CONFIG: assets/units/aatank/aatank.json -> "gameplay" =================
// range/vision (world px, 1 tile = 40), damage (har goli), fireInterval (sec), burstSeconds (lagatar fire), reloadSeconds, shellSpeed, leadTarget, turretTurn..., barrelSep, spread (rad). JSON badalne ke baad server restart karo.
(function loadAATankCfg() {
  try {
    const j = JSON.parse(fs.readFileSync(path.join(__dirname, 'assets', 'units', 'aatank', 'aatank.json'), 'utf8').replace(/^\uFEFF/, ''));
    const g = (j && j.gameplay) || {}, T = TYPES.aatank;
    const map = { range: 'range', vision: 'vision', damage: 'dmg', fireInterval: 'cd', burstSeconds: 'burst', reloadSeconds: 'reload', shellSpeed: 'shellSpeed', turretTurn: 'turretTurn', turretReturnTurn: 'turretReturnTurn', turretReturnDelay: 'turretReturnDelay', fireTolerance: 'fireTol', muzzleDist: 'muzzle', barrelSep: 'barrelSep', spread: 'spread' };
    for (const k in map) if (Number.isFinite(g[k])) T[map[k]] = g[k];
    if (typeof g.leadTarget === 'boolean') T.lead = g.leadTarget;
  } catch (e) { console.warn('[aatank] assets/units/aatank/aatank.json nahi mili ya galat hai -> default AA settings use ho rahe hain (' + e.message + ')'); }
})();
// ================= ROCKET LAUNCHER CONFIG: assets/units/rocketlauncher/rocketlauncher.json -> "gameplay" =================
(function loadRocketCfg() {
  try {
    const j = JSON.parse(fs.readFileSync(path.join(__dirname, 'assets', 'units', 'rocketlauncher', 'rocketlauncher.json'), 'utf8').replace(/^\uFEFF/, ''));
    const g = (j && j.gameplay) || {}, T = TYPES.rocketlauncher;
    const map = { range: 'range', vision: 'vision', damage: 'dmg', salvo: 'salvo', rocketGap: 'rocketGap', reloadSeconds: 'cd', shellSpeed: 'shellSpeed', turretTurn: 'turretTurn', turretReturnTurn: 'turretReturnTurn', turretReturnDelay: 'turretReturnDelay', fireTolerance: 'fireTol', muzzleDist: 'muzzle', spread: 'spread' };
    for (const k in map) if (Number.isFinite(g[k])) T[map[k]] = g[k];
    if (typeof g.leadTarget === 'boolean') T.lead = g.leadTarget;
  } catch (e) { console.warn('[rocketlauncher] assets/units/rocketlauncher/rocketlauncher.json nahi mili ya galat hai -> default settings (' + e.message + ')'); }
})();
// ================= WHEELED VEHICLE PHYSICS (APC = Ural 6x6 truck): assets/units/apc/apc.json =================
// Pehle APC ek "point" ki tarah chalta tha (heading par velocity snap). Ab har gaadi ke 6 tyre alag simulate hote hain:
//   - front axle steer hota hai (Ackermann: andar ka tyre zyada ghoomta hai), peeche ke do axle (bogie) fixed hain, sab 6 wheel drive hain (6x6)
//   - har tyre ka apna slip angle -> lateral force (Pacejka "magic formula"), load (Fz) ke hisaab se grip; friction circle: brake/drive + side force milkar mu*Fz se zyada nahi
//   - load transfer: brake par nose dive, accel par squat, mod par body roll (outer tyre par zyada load) => grip badalta hai
//   - engine: constant-power curve (low speed par torque limit, high speed par power limit) + aero drag + rolling resistance + engine braking
//   - steering rate-limited aur speed/grip ke hisaab se limited (tez speed par gaadi tez nahi mud sakti); turning radius wheelbase se aati hai (minimum ~ L / tan(maxSteer))
//   - driver: heading error se yaw-rate nikalta hai, bahut peeche ka target ho to 3-point-turn (reverse + forward) karta hai
// Saare numbers apc.json ke "physics" aur "gameplay" section se override hote hain (server restart ke baad). Units: world px, seconds.
const APC_PHYS = {
  gravity: 300,          // g (px/s^2): game-time ke hisaab se; mu*g = max brake/corner accel
  mu: 1.0,               // tyre-road friction
  loadFront: 0.34,       // static weight ka kitna hissa front axle par (baaki 2 rear axle barabar)
  cgHeight: 11,          // centre of gravity ki unchai (px) - load transfer ke liye
  enginePeakAccel: 175,  // low speed par max drive accel (px/s^2)
  enginePower: 18500,    // accel * speed <= power  (constant power region)
  reverseSpeed: 85,      // max reverse speed
  brakeAccel: 300,       // max brake decel (tyre grip se bhi limit hota hai)
  dragCoef: 0.00042,     // aero drag: a = dragCoef * v^2
  rollRes: 0.012,        // rolling resistance coefficient
  maxSteer: 0.62,        // front wheel max lock (rad ~ 35 deg)
  steerRate: 2.4,        // steering wheel speed (rad/s)
  gripSteer: 0.8,        // tez speed par steering limit: lateral accel <= gripSteer*mu*g
  steerVMin: 40,         // feed-forward steering ke liye minimum speed
  steerKp: 2.6,          // heading error -> wanted yaw rate (1/s)
  maxYawRate: 1.6,       // driver ka wanted max yaw rate (rad/s)
  steerYawD: 0.20,       // yaw-rate feedback (rad steer per rad/s)
  turnGrip: 0.75,        // corner par speed limit: v*yawRate <= turnGrip*mu*g
  speedKp: 3.2,          // speed controller gain (1/s)
  tyreB: 9.5, tyreC: 1.45, // magic formula stiffness / shape
  lowSpeed: 30,          // slip angle ke denominator mein (low speed regularisation)
  yawInertiaK: 0.30,     // radius of gyration = yawInertiaK * gaadi ki lambai
  substeps: 5,           // har server tick (1/30s) mein itne physics substep
  kturnErr: 2.1,         // heading error (rad) isse zyada + khadi gaadi => reverse karke ghoomo
  kturnSpeed: 55,        // itni speed se kam ho tabhi reverse shuru
  reverseMaxSec: 1.4,    // ek reverse swing max kitni der
  reverseDoneErr: 1.1,   // error itna kam ho jaye to reverse band
  orbitSec: 3.2,        // itni der tak bada error rahe (waypoint ke gird ghoom raha) to reverse se tod do
  pitchGain: 0.00035, rollGain: 0.00030, springHz: 1.7, springDamp: 0.32, // body pitch/roll (sirf visual, client ko jata hai)
  drawScale: 0.3333,     // atlas px -> world px (sprite scale)
  wheelRadiusPx: 13.2,   // atlas px (client wheel spin ke liye)
  // wheels: [fwd, right, steered] atlas px, model origin se (client isi ko draw ke liye use karta hai)
  wheels: [[54.6, 22.0, 1], [54.6, -22.0, 1], [-25.5, 22.0, 0], [-25.5, -22.0, 0], [-53.8, 22.0, 0], [-53.8, -22.0, 0]]
};
let APC_GEO = null;
function apcBuildGeometry(P0) {
  const P = P0 || APC_PHYS, s = P.drawScale;
  const ws = P.wheels.map((w) => ({ fwd: w[0] * s, right: w[1] * s, steer: !!w[2] }));
  const front = ws.filter((w) => w.steer), rear = ws.filter((w) => !w.steer);
  const xf = front.reduce((a, w) => a + w.fwd, 0) / Math.max(1, front.length);
  const xr = rear.reduce((a, w) => a + w.fwd, 0) / Math.max(1, rear.length);
  const cgx = P.loadFront * xf + (1 - P.loadFront) * xr;           // CG, model origin se (px)
  const track = 2 * Math.max(...ws.map((w) => Math.abs(w.right)));
  const length = Math.max(...ws.map((w) => w.fwd)) - Math.min(...ws.map((w) => w.fwd)) + 24;
  const L = xf - xr;                                                 // wheelbase: front axle -> rear bogie centre
  // har wheel: CG se position + static load fraction + kis axle group mein
  const wheels = ws.map((w) => ({
    x: w.fwd - cgx, y: w.right, steer: w.steer,
    q: w.steer ? P.loadFront / (front.length || 1) : (1 - P.loadFront) / (rear.length || 1) // static load fraction (sum = 1)
  }));
  return { wheels, L: Math.max(10, L), track: Math.max(10, track), rg: P.yawInertiaK * length, nFw: Math.max(1, front.length), nRw: Math.max(1, rear.length), nSide: Math.max(1, Math.round(ws.length / 2)) };
}
(function loadApcCfg() {
  try {
    const j = JSON.parse(fs.readFileSync(path.join(__dirname, 'assets', 'units', 'apc', 'apc.json'), 'utf8').replace(/^\uFEFF/, ''));
    const g = (j && j.gameplay) || {}, T = TYPES.apc;
    const map = { hp: 'hp', cost: 'cost', buildSeconds: 'time', speed: 'speed', vision: 'vision', mass: 'mass', radius: 'r', waypointRadius: 'wpRadius' };
    for (const k in map) if (Number.isFinite(g[k])) T[map[k]] = g[k];
    const p = (j && j.physics) || {};
    for (const k in p) if (k !== 'wheels' && Number.isFinite(p[k])) APC_PHYS[k] = p[k];
    if (j && Number.isFinite(j.drawScale)) APC_PHYS.drawScale = j.drawScale;
    if (j && Array.isArray(j.wheels) && j.wheels.length >= 2) APC_PHYS.wheels = j.wheels.map((w) => [Number(w.fwd), Number(w.right), w.steer ? 1 : 0]);
    if (j && j.wheelRadiusPx) APC_PHYS.wheelRadiusPx = j.wheelRadiusPx;
  } catch (e) { console.warn('[apc] assets/units/apc/apc.json nahi mili ya galat hai -> default APC physics use ho rahi hai (' + e.message + ')'); }
  APC_GEO = apcBuildGeometry();
})();
// ================= S-400 (8x8) wheeled physics + gameplay: assets/units/s400/s400.json =================
// APC ki hi wheeledDrive() physics use hoti hai, bas is gaadi ke apne PHYS/GEO (8 tyre, aage ke 2 axle steer) aur numbers.
const S400_PHYS = Object.assign({}, APC_PHYS, {
  loadFront: 0.5, cgHeight: 14, enginePeakAccel: 105, enginePower: 11500, reverseSpeed: 50, brakeAccel: 210, maxSteer: 0.52, steerRate: 1.5, maxYawRate: 0.95, kturnSpeed: 40, springHz: 1.4, springDamp: 0.38,
  drawScale: 0.36, wheelRadiusPx: 10.1,
  wheels: [[52, 15.4, 1], [52, -15.4, 1], [23.8, 15.4, 1], [23.8, -15.4, 1], [-28.6, 15.4, 0], [-28.6, -15.4, 0], [-60.4, 15.4, 0], [-60.4, -15.4, 0]]
});
let S400_GEO = null;
(function loadS400Cfg() {
  try {
    const j = JSON.parse(fs.readFileSync(path.join(__dirname, 'assets', 'units', 's400', 's400.json'), 'utf8').replace(/^\uFEFF/, ''));
    const g = (j && j.gameplay) || {}, T = TYPES.s400;
    const map = { hp: 'hp', cost: 'cost', buildSeconds: 'time', speed: 'speed', vision: 'vision', mass: 'mass', radius: 'r', range: 'range', reloadSeconds: 'cd', salvo: 'salvo', salvoGap: 'salvoGap', raiseSeconds: 'raiseSec', lowerSeconds: 'lowerSec', lowerDelay: 'lowerDelay',
      missileDamageMul: 'samMul', missileSpeedStart: 'samSpeed0', missileSpeedMax: 'samSpeedMax', missileAccel: 'samAccel', missileTurnRate: 'samTurn', missileLife: 'samLife', launchHeight: 'samZ', muzzleFwd: 'muzzleFwd', waypointRadius: 'wpRadius' };
    for (const k in map) if (Number.isFinite(g[k])) T[map[k]] = g[k];
    if (typeof g.hitAll === 'boolean') { T.hitAll = g.hitAll; if (g.hitAll) T.aa = false; }
    const p = (j && j.physics) || {};
    for (const k in p) if (k !== 'wheels' && Number.isFinite(p[k])) S400_PHYS[k] = p[k];
    if (j && Number.isFinite(j.drawScale)) S400_PHYS.drawScale = j.drawScale;
    if (j && Array.isArray(j.wheels) && j.wheels.length >= 2) S400_PHYS.wheels = j.wheels.map((w) => [Number(w.fwd), Number(w.right), w.steer ? 1 : 0]);
    if (j && j.wheelRadiusPx) S400_PHYS.wheelRadiusPx = j.wheelRadiusPx;
  } catch (e) { console.warn('[s400] assets/units/s400/s400.json nahi mili ya galat hai -> default S-400 settings use ho rahi hain (' + e.message + ')'); }
  S400_GEO = apcBuildGeometry(S400_PHYS);
})();
const WH_PHYS = { apc: APC_PHYS, s400: S400_PHYS }, WH_GEO = { apc: APC_GEO, s400: S400_GEO };
// ================= STEALTH SYSTEM =================
// Original game rule: stealth unit tab tak undetected jab tak wo khud fire na kare ya us par fire na ho; detector use expose kar deta hai.
// T.detect = us unit ki stealth-detection radius (world px). Default: spot units apni vision ka 45%. Bases radar/detector tower ki tarah baseDetect se detect karte hain.
const STEALTH = {
  enabled: true,
  minZ: 1.0,          // itni height ke baad hi cloak on (runway/hangar/takeoff par jet dikhta hai)
  altitude: 1.45,     // stealth jet low udta hai (terrain masking); normal jet 1.8
  visualRange: 90,    // koi bhi enemy unit itne paas ho to stealth jet nazar aa jata hai
  baseDetect: 320,    // enemy base radar radius
  revealTicks: 150,   // fire/hit ke baad itne ticks (30/sec) tak visible
  ambushMul: 1.6,     // cloaked pehli volley ka damage multiplier (first strike)
  avoidMargin: 150,   // approach mein enemy detector se itna extra margin rakh ke mudta hai
  recloakWait: true   // hit-and-run: pass ke baad cloak wapas aane tak dobara attack nahi
};
for (const k in TYPES) { const T = TYPES[k]; if (T.detect == null) T.detect = T.spot ? Math.round((T.vision || 0) * 0.45) : 0; }
const costList = (c) => ['concrete', 'steel', 'aluminium'].filter((k) => c[k]).map((k) => c[k] + ' ' + k).join(', ');
const canAfford = (p, c) => ['concrete', 'steel', 'aluminium'].every((k) => (p.res[k] || 0) >= (c[k] || 0));
const spend = (p, c) => { for (const k of ['concrete', 'steel', 'aluminium']) p.res[k] -= (c[k] || 0); };
const refund = (p, c) => { for (const k of ['concrete', 'steel', 'aluminium']) p.res[k] += (c[k] || 0); };
const GROUP_RULES = { maxMembers: 27, slotsPerBase: 5 }; // maxMembers = sabse bada group; har type ka apna groupMax isse chhota/barabar
const CAPTURE_RULES = { enemyHpFraction: 0.35, contestedRadius: 420, reachExtra: 40, time: 4.5, noticeCooldownTicks: 90 };
// ================= GROUP FORMATION (tanks + helicopters) =================
// Group ke saare units apne LEADER (group mein sabse chhota id) ko follow karte hain aur shape unit count se banta hai:
// 2 = jodi | 3 = triangle | 4 = triangle + leader beech mein | 5 = square + center | 6 = pentagon + center | 7 = hexagon + center ...
// 9+ units = andar-bahar ki rings (27 tak), taaki units ke beech gap kam rahe. Polygon ka ek kona hamesha movement / target ki direction mein rehta hai.
const FORM = {
  groundSpacing: 3.0,   // tank: slots ke beech doori = unit radius * ye (chhota = tanks aur paas paas)
  airSpacing: 1.7,      // heli: selectRadius * ye
  groupGap: 40,         // do groups ke formation ke beech px
  ringCap: 8,           // pehli ring mein max 8 unit, doosri mein 16, teesri mein 24 ...
  leaderSpeed: 0.8,     // leader apni max speed ka itna hissa chalta hai (followers catch-up kar sakein)
  headingTurn: 1.8,     // rad/s: formation kitni jaldi ghoomta hai
  joinRadius: 700,      // naya (training se aaya) unit leader ke itne paas ho to hi formation join karta hai (order milte hi sab join)
  turnGate: 0.16,       // ground group: order ke baad SAB units ka muh itne rad (~9 deg) ke andar aane tak sab jagah par ghoomte hain, chalte nahi
  turnMaxWait: 3.5,     // sec: koi unit atka ho to bhi itni der baad group chal padta hai
  lastAddedFirst: true, // ground group mein damage sabse AAKHIR mein add hue tank par jaata hai (wahi pehle destroy hota hai). false = normal (jise goli lagi usi ka hp kam)
  restDelay: 20,        // ticks (~0.7s): leader ruka rahe to group REST ring mein assemble hota hai
  restSpacing: 1.2,     // rest ring mein units ke beech doori multiplier
  lagFree: 1.5, lagFull: 4 // koi follower slot se spacing*lagFree se zyada peeche ho to leader dheema hota hai (spacing*lagFull par sabse dheema)
};
const spacingFor = (T) => T.fly ? (T.selectRadius || T.r * 2.15) * FORM.airSpacing : T.r * FORM.groundSpacing;
const lowestId = (list) => list.reduce((a, b) => (b.id < a.id ? b : a));
// Ground formation group (tank / AA tank) mein damage us member par jaata hai jo group mein sabse LAST add hua (gseq sabse bada).
// Wo mar jaye to bacha hua damage agle last-added par. Baaki sab units (heli, scout, akela tank) normal: jise lagi usi ka hp kam.
let soakTick = -1, soakMap = new Map();
function dealUnitDamage(o, dmg) {
  const T = TYPES[o.type];
  if (!FORM.lastAddedFirst || !T.formation || T.fly || !o.groupId) { o.hp -= dmg; return; }
  if (soakTick !== tick) { soakTick = tick; soakMap = new Map(); }
  const key = o.owner + ':' + o.groupId;
  let list = soakMap.get(key);
  if (!list) {
    list = Object.values(units).filter((m) => m.owner === o.owner && m.groupId === o.groupId && m.hp > 0)
      .sort((a, b) => (b.gseq || b.id) - (a.gseq || a.id));
    soakMap.set(key, list);
  }
  let left = dmg;
  for (const m of list) {
    if (left <= 0) break;
    if (m.hp <= 0) continue;
    const take = Math.min(left, m.hp);
    m.hp -= take; left -= take;
  }
  if (left > 0) o.hp -= left;
}

// Kaun kis par fire kar sakta hai: AA tank sirf air | heli sab par | normal tank/scout sirf ground (aur base)
function canHitUnit(T, o) {
  const air = !!TYPES[o.type].fly;
  if (T.hitAll) return true; // Rocket Launcher: ground + air dono
  return T.aa ? air : (T.fly ? true : !air);
}
const canHitBase = (T) => !T.aa;

// local frame: x = aage (movement/target direction), y = side. n=1..3 mein leader ka slot (0,0) hota hai, n>=4 mein leader beech mein.
function formationOffsets(n, spacing) {
  if (n <= 1) return [{ x: 0, y: 0 }];
  if (n === 2) return [{ x: 0, y: -spacing / 2 }, { x: 0, y: spacing / 2 }];
  const out = [];
  if (n === 3) {
    const R = spacing / (2 * Math.sin(Math.PI / 3));
    for (let k = 0; k < 3; k++) { const a = 2 * Math.PI * k / 3; out.push({ x: Math.cos(a) * R, y: Math.sin(a) * R }); }
    return out;
  }
  // n >= 4: beech mein leader + rings (pehli ring max ringCap, phir 2x, 3x ...). Units rings mein unki capacity ke hisaab se baante jaate hain.
  const r = n - 1, caps = [];
  let total = 0;
  for (let i = 1; total < r; i++) { caps.push(FORM.ringCap * i); total += FORM.ringCap * i; }
  const cnt = caps.map((c) => Math.floor(r * c / total));
  let rest = r - cnt.reduce((s, v) => s + v, 0);
  const order = caps.map((c, i) => ({ i, f: r * c / total - cnt[i] })).sort((x, y) => y.f - x.f);
  for (let k = 0; rest > 0; k = (k + 1) % order.length, rest--) cnt[order[k].i]++;
  let prev = 0;
  cnt.forEach((m, i) => {
    if (m < 1) return;
    const R = Math.max(prev + spacing, m >= 3 ? spacing / (2 * Math.sin(Math.PI / m)) : 0);
    const a0 = i % 2 ? Math.PI / m : 0; // agli ring thodi ghumi hui (units ke beech gap seedha na bane)
    for (let k = 0; k < m; k++) { const a = a0 + 2 * Math.PI * k / m; out.push({ x: Math.cos(a) * R, y: Math.sin(a) * R }); }
    prev = R;
  });
  out.push({ x: 0, y: 0 }); // leader ka slot (aakhri)
  return out;
}
// REST layout: group ruk jaye to leader beech mein, baaki SAB ek hi gol ring mein (muh bahar ki taraf) - original game jaisa assemble.
function restLayout(n, spacing) {
  if (n < 4) return formationLayout(n, spacing);
  const sp = spacing * FORM.restSpacing, m = n - 1, R = Math.max(sp, sp / (2 * Math.sin(Math.PI / m)));
  const offs = [];
  for (let k = 0; k < m; k++) { const a = 2 * Math.PI * k / m; offs.push({ x: Math.cos(a) * R, y: Math.sin(a) * R }); }
  offs.push({ x: 0, y: 0 });
  return { offs, leaderSlot: offs.length - 1, ext: R + sp / 2 };
}
function formationLayout(n, spacing) {
  let offs = formationOffsets(n, spacing), leaderSlot = offs.length - 1;
  if (n < 4) { // leader ko origin par laao (baaki uske hisaab se)
    leaderSlot = 0;
    const s0 = offs[0];
    offs = offs.map((o) => ({ x: o.x - s0.x, y: o.y - s0.y }));
  }
  let ext = 0;
  for (const o of offs) ext = Math.max(ext, Math.hypot(o.x, o.y));
  return { offs, leaderSlot, ext: ext + spacing / 2 };
}

const formState = new Map(); // groupId -> { leaderId, n, heading, offs, slotOf, ext, spacing, dest, seen, reslot }
function getFormState(gid, leader) {
  let st = formState.get(gid);
  if (!st) {
    st = { leaderId: 0, n: 0, heading: Number.isFinite(leader.a) ? leader.a : 0, offs: [], slotOf: new Map(), ext: 0, spacing: 0, dest: null, seen: tick, reslot: true };
    formState.set(gid, st);
  }
  return st;
}
// leader ke frame mein har member apne sabse paas wale khaali slot par (raste cross na hon)
function rebuildSlots(st, members, leader, T) {
  const spacing = spacingFor(T), lay = st.rest ? restLayout(members.length, spacing) : formationLayout(members.length, spacing);
  st.offs = lay.offs; st.ext = lay.ext; st.spacing = spacing; st.slotOf = new Map();
  const fx = Math.cos(st.heading), fy = Math.sin(st.heading);
  const usedU = new Set([leader.id]), usedS = new Set([lay.leaderSlot]);
  st.slotOf.set(leader.id, lay.leaderSlot);
  const pairs = [];
  for (const u of members) {
    if (u === leader) continue;
    const dx = u.x - leader.x, dy = u.y - leader.y, lx = dx * fx + dy * fy, ly = -dx * fy + dy * fx;
    lay.offs.forEach((o, j) => { if (j !== lay.leaderSlot) pairs.push({ u, j, d: (lx - o.x) ** 2 + (ly - o.y) ** 2 }); });
  }
  pairs.sort((p, q) => p.d - q.d);
  for (const q of pairs) {
    if (usedU.has(q.u.id) || usedS.has(q.j)) continue;
    usedU.add(q.u.id); usedS.add(q.j);
    st.slotOf.set(q.u.id, q.j);
  }
}
// Har tick (AI se pehle): har formation group ke liye leader, heading, slots, aur followers ke target positions nikalta hai.
function updateFormations(list) {
  const groups = new Map();
  for (const u of list) {
    if (!TYPES[u.type].formation || !u.groupId || u.hp <= 0) continue;
    let g = groups.get(u.groupId);
    if (!g) groups.set(u.groupId, g = []);
    g.push(u);
  }
  for (const [gid, members] of groups) {
    if (members.length < 2) { // akela unit: normal unit ki tarah
      const u = members[0];
      u.fslot = null; u.fl = 0; u.fext = 0; u.fhead = NaN; u.speedMul = 1; u.fHold = false;
      continue;
    }
    const leader = lowestId(members), T = TYPES[leader.type], st = getFormState(gid, leader);
    st.seen = tick;
    // leader mar gaya: naya leader purana order (destination) jaari rakhta hai
    if (st.leaderId && st.leaderId !== leader.id && st.dest && !leader.move && !leader.target) {
      leader.tx = st.dest.x; leader.ty = st.dest.y; leader.move = true; leader.auto = false; resetNav(leader);
    }
    // REST: leader order-free (move/target nahi) kuch der rahe to group gol ring mein assemble hota hai
    const idleNow = !(leader.move || leader.target);
    st.idleT = idleNow ? (st.idleT || 0) + 1 : 0;
    const wantRest = st.idleT > FORM.restDelay;
    if (wantRest !== !!st.rest) { st.rest = wantRest; st.reslot = true; }
    // formation ka muh: target ho to target ki taraf, warna leader jidher chal raha hai
    const tg = leader.target, tt = tg ? (tg.k === 'b' ? bases[tg.id] : units[tg.id]) : null;
    let want = null;
    if (tt) want = Math.atan2(tt.y - leader.y, tt.x - leader.x);
    else if (leader.move && Math.hypot(leader.vx, leader.vy) > 25) want = Math.atan2(leader.vy, leader.vx);
    else if (leader.move) want = Math.atan2(leader.ty - leader.y, leader.tx - leader.x); // chalne se pehle hi destination ki taraf muh
    if (want !== null) st.heading += clamp(angDiff(want, st.heading), -FORM.headingTurn * DT, FORM.headingTurn * DT);
    if (st.reslot || st.n !== members.length || st.leaderId !== leader.id) {
      rebuildSlots(st, members, leader, T);
      st.reslot = false; st.n = members.length; st.leaderId = leader.id;
    }
    st.dest = leader.move ? { x: leader.tx, y: leader.ty } : null;

    // GROUND GROUP: naya order milte hi pehle SAB units jagah par ghoomte hain (group ki direction mein), phir sab SAATH chalte hain.
    // (Leader pehle nikal jaye aur baaki baad mein ghoomein - ab aisa nahi hoga.)
    if (!T.fly) {
      const act = !!(leader.move || leader.target);
      if (act && !st.wasAct) { st.turnWait = true; st.turnT = 0; }
      st.wasAct = act;
      if (st.turnWait) {
        st.turnT = (st.turnT || 0) + DT;
        let maxErr = 0;
        for (const u of members) {
          if (u !== leader && !u.joined) continue;
          maxErr = Math.max(maxErr, Math.abs(angDiff(st.heading, u.a)));
        }
        if (!act || maxErr < FORM.turnGate || st.turnT > FORM.turnMaxWait) st.turnWait = false;
      }
    } else st.turnWait = false;
    const hold = !!st.turnWait;

    const fx = Math.cos(st.heading), fy = Math.sin(st.heading);
    let lag = 0;
    leader.fslot = null; leader.fl = 0; leader.fext = st.ext; leader.fhead = st.heading; leader.fHold = hold;
    for (const u of members) {
      if (u === leader) continue;
      if (!u.joined) {
        if (Math.hypot(u.x - leader.x, u.y - leader.y) < FORM.joinRadius) u.joined = true;
        else { u.fslot = null; u.fl = 0; u.fext = 0; u.fhead = NaN; u.speedMul = 1; u.fHold = false; continue; }
      }
      const o = st.offs[st.slotOf.get(u.id)] || { x: 0, y: 0 };
      let sx = clamp(leader.x + fx * o.x - fy * o.y, 0, MAPPX), sy = clamp(leader.y + fy * o.x + fx * o.y, 0, MAPPX);
      if (!T.fly && !freeAt(sx, sy, 16)) {
        const f = nearestFree(Math.floor(sx / TILE), Math.floor(sy / TILE));
        if (f) { sx = (f[0] + .5) * TILE; sy = (f[1] + .5) * TILE; }
      }
      u.fslot = { x: sx, y: sy }; u.fl = leader.id; u.fext = st.ext; u.fhead = (st.rest && (o.x || o.y)) ? st.heading + Math.atan2(o.y, o.x) : st.heading; u.speedMul = 1; u.fHold = hold;
      // atka hua follower (door + rukka hua, ~3 sec) group ko rok na de: leader uske liye intezaar nahi karta
      const dl = Math.hypot(u.x - sx, u.y - sy);
      u.stkT = (dl > st.spacing * 2.5 && Math.hypot(u.vx, u.vy) < 12) ? (u.stkT || 0) + 1 : 0;
      if (u.stkT < 90) lag = Math.max(lag, Math.min(400, dl));
    }
    // leader peeche rehne wale followers ka intezaar karta hai (gap na bade)
    const lf = clamp(1 - Math.max(0, lag - st.spacing * FORM.lagFree) / (st.spacing * FORM.lagFull), 0.3, 1);
    leader.speedMul = FORM.leaderSpeed * lf;
  }
  for (const [gid, st] of formState) if (st.seen !== tick) formState.delete(gid);
}
// group ka leader (har groupId ke liye sabse chhota id wala formation unit)
function formLeaders() {
  const m = new Map();
  for (const o of Object.values(units)) {
    if (!TYPES[o.type].formation || !o.groupId) continue;
    const c = m.get(o.groupId);
    if (!c || o.id < c.id) m.set(o.groupId, o);
  }
  return m;
}
// ================= RESOURCE BUILDINGS (Concrete / Steel / Aluminium / Fuel) =================
// Sirf yahan jin base types ko `true` kiya hai unhi par buildings aati hain. Air Base abhi OFF hai (jaisa tumne bola).
// Base spawn hote hi 4 buildings level 0 par hoti hain; upgrade karne par level 1..9 tak badhti hain (sprite badalti hai).
// kinds ka order = client ke slots ka order = sprite folder: g0 concrete, g1 steel, g2 aluminium, g3 fuel
const BUILD = {
  on: { home: true, heli: false, air: false },
  kinds: ['concrete', 'steel', 'aluminium', 'fuel'],
  maxLevel: 9,
  cost: (lv) => ({ concrete: 50 + 30 * lv, steel: 30 + 20 * lv, aluminium: 20 + 10 * lv })  // lv = abhi ka level -> agle level ka resource cost
};
const newBuildLevels = (type) => BUILD.on[type] ? BUILD.kinds.map(() => 0) : null;
const BASE_SPAWN = { every: 5, maxHeli: 30, maxHome:40 , maxAir: 20, awayFromPlayers: 45, gap: 60, clearR: 18, edge: 50 };

// ================= JET FIGHTER CONFIG =================
// Saari distances pixels (world px) mein, Air Base ke origin (b.x, b.y) se offset.
// Runway/hold position art ke hisaab se adjust karni ho to client mein J key dabao: runway (peeli line) aur hold circle (cyan) dikhta hai.
const JET = {
  // Nayi Air Base art (assets/bases/air_base.webp) ke runway ke hisaab se
  runway: { sx: -255, sy: -63, ex: 328, ey: 160 }, // sx,sy = runway ka upar-baayan sira (takeoff start) | ex,ey = neeche-daayan sira
  hold: { x: -60, y: 430 },                        // "base ke samne" circle ka centre
  holdRadius: 100 / 3, holdSpread: 10, holdSpeed: 170, holdTurnMul: 1.5, holdArrive: 60, orbitDir: -1,                   // medium circle: asli orbit radius ~ holdRadius + 55 (+0/30/60 formation spread). orbitDir: -1 = counter-clockwise, +1 = clockwise
  uturnDir: 1,                                     // takeoff ke baad U-turn ki disha (-1 = base ke samne wali taraf)
  // launch  (jet hangar ke darwaze par spawn hota hai, apron se taxi karke runway start par aata hai, ghoom kar takeoff run)
  taxiPath: [{ x: 107, y: -78 }, { x: 17, y: -35 }, { x: -122, y: -41 }], // pehla point = hangar ka darwaza (spawn); iske baad runway.sx,sy
  taxiSpeed: 130, taxiAccel: 220, taxiTurn: 3.5,
  takeoffAccel: 240, rotateSpeed: 300,             // is speed pe takeoff (rotate)
  liftoffMaxFrac: 0.8,                             // runway ke itne fraction tak har haal mein takeoff (runway khatam hone se pehle)
  climbSeconds: 3.0, climbSpeed: 420, uturnZ: 1.1, uturnAlign: 0.4, uturnMinTurn: 1.0, spawnGap: 120,
  // flight
  cruiseSpeed: 480, passSpeed: 580, turnGain: 2.5, yawAccel: 5, edgeMargin: 260,
  // attack pass state machine (CRUISE -> ATTACK_PASS -> REPOSITION -> ATTACK_PASS -> HOLDING_CIRCLE)
  entryDist: 900, minEntry: 260, entryAngle: 0.45, // pass shuru karne ki distance window aur angle (rad)
  commitDist: 170,                                 // is distance ke baad seedha pass-end waypoint ki taraf
  passOverrun: 420, waypointRadius: 70,            // pass-end waypoint = target ke aage itni doori
  passMaxTime: 5, passLimit: 4, autoPassLimit: 2,  // pass duration (sec), max passes (command / auto-engage)
  passCooldown: 1.0,                               // do passes ke beech minimum wait (sec)
  repoDist: 800, repoMaxTime: 16, repoMinTime: 1.0, repoTurn: 0.9, // reposition: itni door jaake side se wapas mudta hai
  fireConeMin: 0.05, fireConeMax: 0.3, maxShotsPerPass: 40,         // fire cone target ke size/distance se nikalta hai
  autoEngage: true, autoRange: 480, autoCooldown: 6 // command khatam hone ke baad itne sec tak auto-engage band (jet circle mein rehta hai)
};
JET.runwayLen = Math.hypot(JET.runway.ex - JET.runway.sx, JET.runway.ey - JET.runway.sy);
JET.runwayAng = Math.atan2(JET.runway.ey - JET.runway.sy, JET.runway.ex - JET.runway.sx);
// Stealth Jet flight/combat tuning (JET ke upar override): dheema + lamba approach, 1 strike pass phir door nikal kar re-cloak, phir doosri taraf se wapas
const JETS = Object.assign({}, JET, {
  cruiseSpeed: 400, passSpeed: 520, holdSpeed: 150, turnGain: 2.2, yawAccel: 3.6,
  entryDist: 1100, entryAngle: 0.35, commitDist: 220, passOverrun: 520, passMaxTime: 6,
  passLimit: 2, autoPassLimit: 1, passCooldown: 1.5, maxShotsPerPass: 14, fireConeMin: 0.04,
  repoDist: 1050, repoMaxTime: 20, repoMinTime: 2.0, repoTurn: 1.25,   // wide flank arc (alag direction se dobara attack)
  autoRange: 700, autoCooldown: 8
});
const jcfg = (u) => (TYPES[u.type] && TYPES[u.type].stealth ? JETS : JET);
const JS = { NONE: 0, TAXI: 1, TAKEOFF: 2, CLIMB: 3, UTURN: 4, HOLDING_CIRCLE: 5, CRUISE: 6, ATTACK_PASS: 7, REPOSITION: 8 };
const JS_NAMES = Object.keys(JS);
let jetPassSeq = 0;

let nextGroupId = 1;
const FOG = { on: false, revealBases: true }; // fog of war band
const SHELL = { speed: 700, life: 1.2, hitr: 10, knock: 80 };

// ================= JET MISSILES: config = assets/missile/missile_fx.json =================
// "gameplay" section server use karta hai; poori file client ko 'hello' mein jaati hai (sprites / render / sounds).
// JSON badalne ke baad server restart karo. File na mile/kharab ho to neeche ke default chalenge.
const MISSILE_DEFAULT_GAMEPLAY = {
  enabled: true, replaceGuns: true,
  launchRange: 620, launchCone: 0.55, cooldown: 0.7, salvo: 2, perPass: 3, pylonOffset: 11, noseOffset: 26,
  speedStart: 320, speedMax: 760, accel: 520, turnRate: 3.4, terminalBoost: 1.2, terminalDist: 260,
  lead: true, maxLeadTime: 1.2, life: 3.4, orphanLife: 0.8, armTime: 0.1, retargetRadius: 420,
  hitRadius: 14, damage: 30, blastRadius: 70, splashDamage: 20, maxActive: 120
};
function loadMissileCfg() {
  let j = {};
  try { j = JSON.parse(fs.readFileSync(path.join(__dirname, 'assets', 'missile', 'missile_fx.json'), 'utf8').replace(/^\uFEFF/, '')); }
  catch (e) { console.warn('[missile] assets/missile/missile_fx.json nahi mili ya galat hai -> default gameplay use ho raha hai (' + e.message + ')'); j = {}; }
  const g = { ...MISSILE_DEFAULT_GAMEPLAY, ...((j && j.gameplay) || {}) };
  for (const k in MISSILE_DEFAULT_GAMEPLAY) {
    const d = MISSILE_DEFAULT_GAMEPLAY[k];
    if (typeof d === 'number' && !Number.isFinite(g[k])) g[k] = d;
    if (typeof d === 'boolean') g[k] = !!g[k];
  }
  j.gameplay = g;
  return j;
}
const MISSILE_CFG = loadMissileCfg(), MG = MISSILE_CFG.gameplay;

// ================= TANK FX: config = assets/tank/tank_fx.json =================
// Tank ka muzzle flash / shell sprite / hit / death / wreck / fire sound. Poori file client ko 'hello' mein jaati hai.
// "types" = kaun se unit types ye effects use karte hain (default sirf 'tank'; APC fire hi nahi karta isliye usme nahi hai).
// JSON badalne ke baad server restart karo. File na mile/kharab ho to client ke built-in default chalenge.
function loadTankCfg() {
  let j = {};
  try { j = JSON.parse(fs.readFileSync(path.join(__dirname, 'assets', 'tank', 'tank_fx.json'), 'utf8').replace(/^\uFEFF/, '')); }
  catch (e) { console.warn('[tank] assets/tank/tank_fx.json nahi mili ya galat hai -> default tank FX use honge (' + e.message + ')'); j = {}; }
  if (!j || typeof j !== 'object' || Array.isArray(j)) j = {};
  return j;
}
const TANK_CFG = loadTankCfg();
const TANK_FX_TYPES = new Set(TANK_CFG.enabled === false ? [] : (Array.isArray(TANK_CFG.types) && TANK_CFG.types.length ? TANK_CFG.types : ['tank']));
if (TANK_FX_TYPES.has('tank')) { TANK_FX_TYPES.add('aatank'); TANK_FX_TYPES.add('rocketlauncher'); TANK_FX_TYPES.add('s400'); }
const FIELDS = ['id', 'owner', 'type', 'x', 'y', 'hp', 'a', 'z', 'groupId', 'captureProgress', 'ta', 'vx', 'vy', 'js', 'jp', 'st', 'bs', 'wh', 'el'];
const mapRoll = Math.floor(Math.random() * 10);
const MAP_TYPE = mapRoll < 6 ? 'basic' : 'heli';

// ================= BASES =================
// Base art = ek-ek poori image (assets/bases/*.webp). Neeche sab points IMAGE PIXEL mein hain:
//   s = image -> world scale, o = base ka origin (b.x, b.y), poly = zameen/cliff ka outline (isme ground gaadi nahi ja sakti)
// s ya o badlo to index.html ka BASE_LAYOUT bhi badalna: x = -o[0]*s, y = -o[1]*s
const BASE_ART = {
  home: { s: 0.44, o: [760, 540], poly: [[10,640],[20,420],[100,330],[150,250],[300,190],[420,60],[640,10],[760,90],[960,170],[1010,240],[1200,300],[1450,420],[1525,500],[1520,640],[1420,720],[1260,820],[1320,890],[1215,960],[1130,970],[1000,880],[900,950],[700,975],[450,960],[240,870],[100,790],[20,700]] },
  heli: { s: 0.46, o: [762, 532], poly: [[10,640],[20,540],[90,440],[110,370],[200,300],[300,230],[380,120],[500,60],[640,5],[740,60],[870,30],[960,110],[1140,140],[1290,250],[1400,330],[1480,430],[1515,520],[1500,640],[1400,740],[1250,850],[1100,920],[900,940],[700,950],[600,900],[500,975],[310,925],[280,900],[150,830],[40,730]] },
  air:  { s: 0.58, o: [770, 500], poly: [[10,520],[40,430],[100,320],[290,270],[350,200],[390,120],[480,60],[580,20],[740,70],[800,40],[860,5],[920,90],[1180,170],[1300,250],[1400,320],[1470,400],[1520,480],[1535,640],[1450,700],[1420,740],[1505,780],[1505,850],[1380,920],[1200,990],[1000,1000],[900,940],[700,870],[500,800],[300,730],[120,660],[20,590]] }
};
const artPoint = (type, ix, iy) => { const A = BASE_ART[type]; return { x: Math.round((ix - A.o[0]) * A.s), y: Math.round((iy - A.o[1]) * A.s) }; };
// FOOT: outline world px mein (origin se offset) + uska bounding box (tiles mein)
const FOOT = {};
for (const type in BASE_ART) {
  const pts = BASE_ART[type].poly.map((p) => artPoint(type, p[0], p[1]));
  const xs = pts.map((p) => p.x / TILE), ys = pts.map((p) => p.y / TILE);
  FOOT[type] = {
    pts, cx: (Math.min(...xs) + Math.max(...xs)) / 2, cy: (Math.min(...ys) + Math.max(...ys)) / 2,
    rx: (Math.max(...xs) - Math.min(...xs)) / 2, ry: (Math.max(...ys) - Math.min(...ys)) / 2
  };
}
function inPoly(px, py, pts) {
  let inside = false;
  for (let i = 0, j = pts.length - 1; i < pts.length; j = i++) {
    const a = pts[i], b = pts[j];
    if ((a.y > py) !== (b.y > py) && px < (b.x - a.x) * (py - a.y) / (b.y - a.y) + a.x) inside = !inside;
  }
  return inside;
}
function segDist(px, py, a, b) {
  const dx = b.x - a.x, dy = b.y - a.y, k = Math.max(0, Math.min(1, ((px - a.x) * dx + (py - a.y) * dy) / (dx * dx + dy * dy || 1)));
  return Math.hypot(px - a.x - dx * k, py - a.y - dy * k);
}
// base ka hit-circle radius (goli/missile/hover ke liye)
const BASE_R = { home: 150, heli: 150, air: 220 };
// Heli sirf Heli Base se, jet sirf Air Base se, tank/scout/APC Home Base se
const canProduceAt = (baseType, at) => baseType === at;
// APC capture ke liye base ke "mooh" (entrance) ka point: base origin se offset (px). Art ke hisaab se adjust kar sakte ho.
const BASE_MOUTH = {
  home: artPoint('home', 1300, 1045),  // ramp ke neeche
  heli: artPoint('heli', 360, 1040),   // road ke neeche
  air:  artPoint('air', 480, 905)      // saamne wale cliff ke neeche
};
const MOUTH_REACH = 45;      // APC mooh ke itne px ke andar aaye tabhi capture shuru
// Home Base: gaadi TANK SPAWN pad par banti hai aur ramp se bahar aati hai (is raaste par collision off)
const HOME_PAD = artPoint('home', 950, 590);
const HOME_EXIT = [artPoint('home', 1080, 775), artPoint('home', 1215, 945), artPoint('home', 1330, 1095)];
const HOME_EXIT_SPEED = 130;
const HELI_HATCH = { x: 0, y: 0 };
const HELI_FLIGHT_ALTITUDE = 1.8;
const HELI_TAKEOFF_SECONDS = 1.45;
const HELI_EXIT_DISTANCE = 145;
let heliN = 0, exitN = 0;

// ---- ped girne ka config ----
const FALL = {
  minSpeed: 1,      // jo bhi gaadi hil rahi ho wo ped gira degi
  chance: 1,        // 100% - ped girna pakka
  reach: 6,
  spread: 14,
  pushKeep: 0.88,
  pathCost: 6,
  catchUp: 400
};
const FALL_START = [1, 18, 36, 54];

// ================= AIR CRASH SYSTEM (original game ke response.txt se) =================
// Original: air unit mar jaye to turant gayab nahi hota. Wo ~66 frame tak neeche girta hai (height seedhi line mein ghat-ti hai),
// heli lattu ki tarah ghoomta hai (har frame 1 step = 5deg, direction random), jet seedha girta hai, y mein thoda aage khisakta hai,
// aur height 0 hote hi ground par explosion. Yahan wahi: server sirf timing + impact point nikalta hai, client girta hua wreck draw karta hai.
const CRASH = {
  enabled: true,       // false = purana behaviour (turant explosion)
  minZ: 0.25,          // is se kam height (base/ground par takeoff ke waqt) par crash nahi, seedha blast
  fallRate: { heli: 1.75, jet: 2.8 }, // altitude units / sec (original: heli 1.515 px/frame, jet 2.348 px/frame, 60fps)
  spin: 5.24,          // rad/s (heli): 300 deg/s = original ka 1 step (5deg) per frame
  driftY: 60,          // world px/sec: girte waqt screen ke neeche ki taraf khisakna (original: KN += 2 per frame)
  momentum: 0.5,       // marne ke waqt ki speed ka itna hissa bachta hai (girte-girte 0 tak ghat-ta hai)
  maxCarry: 420,       // carry speed ki hadd (px/s) - jet ki bahut tez speed se wreck door na ud jaye
  impactDamage: 0,     // ground units par crash splash damage (0 = original jaisa, koi damage nahi). Chahiye to 20-40 karo
  impactRadius: 60
};
const PROTO = { trees: 'trees', snd: 'snd', fallen: 'fallen' };

// ================= MAP =================
let seed = (Math.floor(Math.random() * 4294967296) + (MAP_TYPE === 'heli' ? 1000003 : 0)) >>> 0;
function rnd() { seed = (seed * 1664525 + 1013904223) % 4294967296; return seed / 4294967296; }

const grid = new Uint8Array(STRIDE * STRIDE).fill(1);
const gi = (c, r) => STRIDE * r + c;
for (let r = 0; r < N; r++) grid.fill(0, gi(0, r), gi(0, r) + N);

const riverBands = [], riverCenters = [];
// River patli aur smooth: RIVER_HALF = aadha width (tile). 1.3 => ~2.6 tile (pehle 5 tile). Aur patli/chaudi karni ho to yahi number badlo.
const RIVER_HALF = 1.3;
for (const b of [230, 670]) {
  let fc = b + 0.5, v = 0;
  const band = new Array(N), cen = new Array(N);
  for (let r = 0; r < N; r++) {
    v = v * 0.96 + (rnd() - 0.5) * 0.05;               // dheere dheere badalta slope => smooth mod (pehle har row par jhatka)
    v = Math.max(-0.22, Math.min(0.22, v));
    fc += v;
    if (fc < b + 0.5 - 15) { fc = b + 0.5 - 15; v = Math.abs(v) * 0.5; }
    if (fc > b + 0.5 + 15) { fc = b + 0.5 + 15; v = -Math.abs(v) * 0.5; }
    cen[r] = Math.round(fc * 100) / 100;
    band[r] = Math.floor(fc);
    for (let c = Math.ceil(fc - RIVER_HALF - 0.5); c <= Math.floor(fc + RIVER_HALF - 0.5); c++) grid[gi(c, r)] = (r % 150 < 4) ? 3 : 1;
  }
  riverBands.push(band);
  riverCenters.push(cen);
}

for (let i = 0; i < 80; i++) {
  const cx = rnd() * N | 0, cy = rnd() * N | 0, rad = 4 + rnd() * 8;
  for (let r = Math.max(0, cy - 13); r < Math.min(N, cy + 14); r++)
    for (let c = Math.max(0, cx - 13); c < Math.min(N, cx + 14); c++)
      if (Math.hypot(c - cx, r - cy) < rad) grid[gi(c, r)] = 1;
}

for (let i = 0; i < 40000; i++) {
  const c = rnd() * N | 0, r = rnd() * N | 0;
  if (grid[gi(c, r)] === 0) grid[gi(c, r)] = 2;
}

function clearLandDisk(c, r, radius) {
  const rr = radius * radius;
  for (let y = Math.max(0, r - radius); y <= Math.min(N - 1, r + radius); y++)
    for (let x = Math.max(0, c - radius); x <= Math.min(N - 1, c + radius); x++)
      if ((x - c) * (x - c) + (y - r) * (y - r) <= rr) grid[gi(x, y)] = 0;
}

const spawnSlots = [];
for (let i = 0; i < 16; i++) {
  const c = 120 + (i % 4) * 220, r = 120 + Math.floor(i / 4) * 220;
  clearLandDisk(c, r, 14);
  spawnSlots.push({ c, r, used: false });
}
// Neutral base locations are selected once per server start, but the bases appear over time.
// This keeps every client on the same map while avoiding water, bridges and player spawn areas.
const baseSites = []; // { id, type: 'heli'|'home'|'air', c, r, active }
function waterNear(c, r, radius) {
  for (let y = Math.max(0, r - radius); y <= Math.min(N - 1, r + radius); y++) {
    for (let x = Math.max(0, c - radius); x <= Math.min(N - 1, c + radius); x++) {
      const tileType = grid[gi(x, y)];
      if ((tileType === 1 || tileType === 3) && Math.hypot(x - c, y - r) <= radius) return true;
    }
  }
  return false;
}
(function pickBaseSites() {
  const wanted = [
    ...Array(BASE_SPAWN.maxHeli).fill('heli'),
    ...Array(BASE_SPAWN.maxHome).fill('home'),
    ...Array(BASE_SPAWN.maxAir).fill('air')
  ];
  for (const type of wanted) {
    for (let tries = 0; tries < 6000; tries++) {
      const c = BASE_SPAWN.edge + Math.floor(rnd() * (N - 2 * BASE_SPAWN.edge));
      const r = BASE_SPAWN.edge + Math.floor(rnd() * (N - 2 * BASE_SPAWN.edge));
      if (spawnSlots.some((s) => Math.hypot(s.c - c, s.r - r) < BASE_SPAWN.awayFromPlayers)) continue;
      if (baseSites.some((site) => Math.hypot(site.c - c, site.r - r) < BASE_SPAWN.gap)) continue;
      if (waterNear(c, r, BASE_SPAWN.clearR + 4)) continue;
      baseSites.push({ id: 'site-' + baseSites.length, type, c, r, active: false });
      clearLandDisk(c, r, BASE_SPAWN.clearR);
      break;
    }
  }
})();

// ================= POORE MAP PE PED + BASE KE CLIFF KE SIDES PE PED =================
// Har base (player home + neutral heli/home/air) ke cliff ke bahar ek ped ki ring banti hai.
// Base ka "mooh" (entrance) aur air base ka runway khula chhodte hain taaki gaadi/jet na ruke.
const TREES = {
  randomTries: 90000,   // poore map pe bikhre ped (pehle ke 40000 ke upar)
  groves: 550,          // ped ke jhund (forest patches)
  groveMin: 3, groveMax: 8, groveDensity: 0.6,
  cliffDensity: 0.92,   // cliff ke sides pe kitne % jagah ped
  ringWidth: 140        // cliff ke outline se itne px bahar tak ped ki ring
};
(function plantTrees() {
  const put = (c, r) => { if (c >= 0 && r >= 0 && c < N && r < N && grid[gi(c, r)] === 0) grid[gi(c, r)] = 2; };
  // saari base jagahen: player spawn slots (home) + neutral sites
  const spots = [
    ...spawnSlots.map((s) => ({ c: s.c, r: s.r, type: 'home', clear: 14 })),
    ...baseSites.map((s) => ({ c: s.c, r: s.r, type: s.type, clear: BASE_SPAWN.clearR }))
  ];
  const inClear = (c, r) => spots.some((s) => (s.c - c) * (s.c - c) + (s.r - r) * (s.r - r) <= s.clear * s.clear);

  for (let i = 0; i < TREES.randomTries; i++) {
    const c = rnd() * N | 0, r = rnd() * N | 0;
    if (!inClear(c, r)) put(c, r);
  }
  for (let g = 0; g < TREES.groves; g++) {
    const gc = rnd() * N | 0, gr = rnd() * N | 0, rad = TREES.groveMin + rnd() * (TREES.groveMax - TREES.groveMin);
    if (inClear(gc, gr)) continue;
    for (let r = Math.floor(gr - rad); r <= Math.ceil(gr + rad); r++)
      for (let c = Math.floor(gc - rad); c <= Math.ceil(gc + rad); c++)
        if (Math.hypot(c - gc, r - gr) < rad && rnd() < TREES.groveDensity && !inClear(c, r)) put(c, r);
  }

  // cliff ring: art ke outline ke bahar. Ped ka dabba art ko chhue to nahi lagate (client use chhupa deta, par wo raasta rokta).
  for (const s of spots) {
    const f = FOOT[s.type] || FOOT.home, mouth = BASE_MOUTH[s.type] || BASE_MOUTH.home;
    const ox = (s.c + 0.5) * TILE, oy = (s.r + 0.5) * TILE, pad = Math.ceil(TREES.ringWidth / TILE) + 1;
    for (let r = Math.floor(s.r + f.cy - f.ry) - pad; r <= Math.ceil(s.r + f.cy + f.ry) + pad; r++) {
      for (let c = Math.floor(s.c + f.cx - f.rx) - pad; c <= Math.ceil(s.c + f.cx + f.rx) + pad; c++) {
        const x = (c + 0.5) * TILE - ox, y = (r + 0.5) * TILE - oy;
        let touches = false;
        for (const dx of [-30, 0, 30]) for (const dy of [-60, -30, 0, 10]) if (inPoly(x + dx, y + dy, f.pts)) touches = true;
        if (touches) continue;
        let d = 1e9;
        for (let i = 0, j = f.pts.length - 1; i < f.pts.length; j = i++) d = Math.min(d, segDist(x, y, f.pts[j], f.pts[i]));
        if (d > TREES.ringWidth) continue;
        if (Math.hypot(x - mouth.x, y - mouth.y) < 190) continue;                     // mooh ke paas khula
        if (y > mouth.y && Math.abs(x - mouth.x) < 130) continue;                     // mooh ke neeche nikalne ka raasta
        if (s.type === 'home' && x > mouth.x - 100 && y > mouth.y - 60 && x < mouth.x + 200) continue; // ramp ka nikaas
        if (rnd() < TREES.cliffDensity * (d < TREES.ringWidth / 2 + 40 ? 1 : 0.7)) put(c, r);
      }
    }
  }
})();

// ================= MAP CHUNKS =================
// Pura map ab 'hello' mein nahi jaata (pehle ~1.4MB grid). Client sirf wahi chunks maangta hai jo screen ke paas hon ('chunks' command).
// Hello mein sirf chhota minimap overview (mini) jaata hai. CS = chunk ka size (tiles), MINI_K = minimap mein 1 cell = itne tiles.
const CS = 64, CHN = Math.ceil(N / CS), MINI_K = 4, MINI_N = Math.ceil(N / MINI_K);
const miniGrid = new Uint8Array(MINI_N * MINI_N);
for (let my = 0; my < MINI_N; my++) for (let mx = 0; mx < MINI_N; mx++) {
  let water = 0, bridge = 0, trees = 0;
  for (let j = 0; j < MINI_K; j++) for (let i = 0; i < MINI_K; i++) {
    const c = mx * MINI_K + i, r = my * MINI_K + j;
    if (c >= N || r >= N) continue;
    const v = grid[gi(c, r)];
    if (v === 1) water++; else if (v === 3) bridge++; else if (v === 2) trees++;
  }
  miniGrid[my * MINI_N + mx] = bridge ? 3 : water ? 1 : trees >= 8 ? 2 : 0;
}
const miniB64 = zlib.deflateSync(Buffer.from(miniGrid)).toString('base64');

// ================= PED GIRNA =================
const fall = new Uint8Array(STRIDE * STRIDE);
const activeFalls = new Set();
const touchedList = [];
const dirty = new Set();
let sndQ = [];

const standing = (c, r) => c >= 0 && r >= 0 && c < N && r < N && grid[gi(c, r)] === 2 && fall[gi(c, r)] === 0;

function treeInWay(x, y, rad) {
  const c0 = Math.floor((x - rad) / TILE), c1 = Math.floor((x + rad) / TILE);
  const r0 = Math.floor((y - rad) / TILE), r1 = Math.floor((y + rad) / TILE);
  return standing(c0, r0) || standing(c1, r0) || standing(c0, r1) || standing(c1, r1);
}

function startFall(i, heading, sourceUnit) {
  const step = ((Math.round(heading / (2 * Math.PI) * 72) % 72) + 72) % 72;
  const q = Math.floor(step / 18);
  fall[i] = FALL_START[q];
  activeFalls.add(i);
  touchedList.push(i);
  dirty.add(i);
  if (sourceUnit) sndQ.push([i, Math.floor(Math.random() * 3), sourceUnit.id, Math.round(sourceUnit.x), Math.round(sourceUnit.y), sourceUnit.type]);
}

function animateTrees() {
  for (const i of activeFalls) {
    fall[i]++;
    dirty.add(i);
    if (fall[i] % 18 === 17) activeFalls.delete(i);
  }
}

function fellTrees(u) {
  const T = TYPES[u.type], sp = Math.hypot(u.vx, u.vy);
  if (T.fly || sp < FALL.minSpeed) return;
  let ddx = u.dvx || 0, ddy = u.dvy || 0, dl = Math.hypot(ddx, ddy);
  if (dl < 1) { ddx = u.vx; ddy = u.vy; dl = sp; }
  // 100% girna: gaadi ke footprint + thoda aage ke andar jitne bhi khade ped hain, sab gir jate hain
  const half = T.r + FALL.reach;
  const px = u.x + ddx / dl * (T.r + 4), py = u.y + ddy / dl * (T.r + 4);
  const c0 = Math.floor((px - half) / TILE), c1 = Math.floor((px + half) / TILE);
  const r0 = Math.floor((py - half) / TILE), r1 = Math.floor((py + half) / TILE);
  const heading = Math.atan2(ddy, ddx);
  let first = true;
  for (let r = r0; r <= r1; r++) for (let c = c0; c <= c1; c++) {
    if (c < 0 || r < 0 || c >= N || r >= N) continue;
    const i = gi(c, r);
    if (grid[i] === 2 && fall[i] === 0) { startFall(i, heading, first ? u : null); first = false; }
  }
}

function treesFor(p, see, out, cell) {
  if (p.known.get(cell) === fall[cell]) return;
  const c = cell % STRIDE, r = (cell / STRIDE) | 0;
  if (!see((c + .5) * TILE, (r + .5) * TILE)) return;
  out.push([cell, fall[cell]]);
  p.known.set(cell, fall[cell]);
}

function packFalls(p, mb) {
  const cells = [];
  for (const i of touchedList) {
    const c = i % STRIDE, r = (i / STRIDE) | 0;
    if (!FOG.on || Math.hypot((c + .5) * TILE - mb.x, (r + .5) * TILE - mb.y) <= BASE.vision) cells.push(i);
  }
  const buf = Buffer.alloc(cells.length * 4);
  cells.forEach((i, k) => {
    buf.writeUInt32LE((i | (fall[i] << 24)) >>> 0, k * 4);
    p.known.set(i, fall[i]);
  });
  return zlib.deflateSync(buf).toString('base64');
}

// ================= CHALNE LAYAK JAGAH =================
function inFoot(x, y, ox, oy, f) {   // x,y,ox,oy tiles mein
  return inPoly((x - ox) * TILE, (y - oy) * TILE, f.pts);
}

const blocked = new Uint8Array(STRIDE * STRIDE);
function stampBase(b, value) {
  const footprint = FOOT[b.type] || FOOT.home;
  const ox = b.x / TILE, oy = b.y / TILE;
  for (let r = Math.floor(oy + footprint.cy - footprint.ry) - 1; r <= Math.ceil(oy + footprint.cy + footprint.ry) + 1; r++) {
    for (let c = Math.floor(ox + footprint.cx - footprint.rx) - 1; c <= Math.ceil(ox + footprint.cx + footprint.rx) + 1; c++) {
      if (c >= 0 && r >= 0 && c < N && r < N && inFoot(c + 0.5, r + 0.5, ox, oy, footprint)) {
        blocked[gi(c, r)] = value;
      }
    }
  }
}
function siteBlocked(c, r) {
  return c < 0 || r < 0 || c >= N || r >= N || blocked[gi(c, r)] !== 0;
}

const tileOK = (c, r) => {
  if (c < 0 || r < 0 || c >= N || r >= N || siteBlocked(c, r)) return false;
  const i = gi(c, r), t = grid[i];
  return t === 0 || t === 3 || (t === 2 && fall[i] % 18 === 17);
};

function stepCost(c, r) {
  if (c < 0 || r < 0 || c >= N || r >= N || siteBlocked(c, r)) return 0;
  const i = gi(c, r), t = grid[i];
  if (t === 0 || t === 3) return 1;
  if (t === 2) return fall[i] % 18 === 17 ? 1 : FALL.pathCost;
  return 0;
}

function freeAt(x, y, rad) {
  const c0 = Math.floor((x - rad) / TILE), c1 = Math.floor((x + rad) / TILE);
  const r0 = Math.floor((y - rad) / TILE), r1 = Math.floor((y + rad) / TILE);
  return tileOK(c0, r0) && tileOK(c1, r0) && tileOK(c0, r1) && tileOK(c1, r1);
}

// ================= STATE =================
const players = {}, bases = {}, units = {};
let shells = [], events = [], nextPlayerId = 1, nextId = 1, tick = 0;
let missiles = [], missileSeq = 0; // jet missiles (homing)
let wrecks = [], wreckSeq = 0; // girte hue (crashing) air units

// Neutral home/heli/air bases are spawned gradually by spawnNeutralBase() in the game loop.

const ev = (...a) => { if (events.length < (a[0] === 'f' ? 80 : 240)) events.push(a); }; // 'f' (fire) ki limit alag: AA tank ki tez fire se hit/death events na dabe
const clamp = (v, lo, hi) => Math.max(lo, Math.min(hi, v));
const note = (p, text) => {
  if (p && p.ws && p.ws.readyState === 1) p.ws.send(JSON.stringify({ type: 'note', text }));
};
const noteAll = (text) => { for (const p of Object.values(players)) if (p.alive) note(p, text); };

function angDiff(a, b) {
  let d = (a - b) % (2 * Math.PI);
  if (d > Math.PI) d -= 2 * Math.PI;
  if (d < -Math.PI) d += 2 * Math.PI;
  return d;
}

// ---- Wheeled vehicle step (APC): 6 tyre, slip angle, load transfer, steering, 3-point-turn driver ----
function wheeledInit(u) {
  Object.assign(u, { wz: 0, sa: 0, gear: 1, pit: 0, pitV: 0, rol: 0, rolV: 0, sr: 0, axF: 0, ayF: 0, rvT: 0, errT: 0, whInit: 1 });
}
function wheeledDrive(u, T, dvx, dvy) {
  if (!u.whInit) wheeledInit(u);
  const P = WH_PHYS[u.type] || APC_PHYS, G = WH_GEO[u.type] || APC_GEO, g = P.gravity, mu = P.mu;
  const moving = Math.hypot(dvx, dvy) > 1;
  const vWant = Math.hypot(dvx, dvy);
  const hd = moving ? Math.atan2(dvy, dvx) : u.a;
  let wz = (u.wz || 0) + (u.yaw || 0); u.yaw = 0;      // collision/hit se mila spin ab real yaw rate hai, tyre grip ise khud damp karte hain
  let a = u.a, fx = Math.cos(a), fy = Math.sin(a);
  let vf = u.vx * fx + u.vy * fy, vr = -u.vx * fy + u.vy * fx;
  const vf0 = vf;

  // ---------- DRIVER ----------
  const err = moving ? angDiff(hd, a) : 0, aerr = Math.abs(err);
  if (moving) {
    if (u.gear > 0) {
      if (aerr > P.kturnErr && Math.abs(vf) < P.kturnSpeed && vWant > 12) { u.gear = -1; u.rvT = P.reverseMaxSec; }
      u.errT = aerr > 1.0 ? u.errT + DT : 0;
      if (u.errT > P.orbitSec) { u.gear = -1; u.rvT = P.reverseMaxSec; u.errT = 0; }   // waypoint ke gird chakkar => reverse se tod do
    } else {
      u.rvT -= DT;
      if (u.rvT <= 0 || aerr < P.reverseDoneErr) { u.gear = 1; u.errT = 0; }
    }
  } else { u.gear = 1; u.errT = 0; }

  const gear = u.gear;
  let wDes = moving ? clamp(P.steerKp * err, -P.maxYawRate, P.maxYawRate) : 0;
  let vCmd = 0;
  if (moving) {
    vCmd = gear > 0 ? vWant * clamp(1.15 - aerr / 1.2, 0.3, 1) : Math.min(vWant * 0.6, P.reverseSpeed);
    vCmd = Math.min(vCmd, P.turnGrip * mu * g / Math.max(Math.abs(wDes), 0.05));       // corner mein grip se zyada speed nahi
  }
  const vTarget = gear * vCmd;

  // steering: kinematic feed-forward + yaw-rate feedback, grip aur rate se limited
  let sa = u.sa;
  const vEff = gear * Math.max(Math.abs(vf), P.steerVMin);
  let dCmd = moving ? Math.atan(G.L * wDes / vEff) + P.steerYawD * (wDes - wz) * gear : 0;
  const dLim = Math.min(P.maxSteer, Math.atan(G.L * P.gripSteer * mu * g / Math.max(vf * vf, 400)));
  dCmd = clamp(dCmd, -dLim, dLim);
  sa += clamp(dCmd - sa, -P.steerRate * DT, P.steerRate * DT);
  sa = clamp(sa, -P.maxSteer, P.maxSteer);
  u.sa = sa;

  // longitudinal accel command (speed controller + resistance feed-forward)
  const resist = (v) => P.dragCoef * v * Math.abs(v) + P.rollRes * g * Math.tanh(v / 4);
  let aCmd = P.speedKp * (vTarget - vf) + resist(vf);
  if (!moving && Math.abs(vf) < 8 && Math.abs(vr) < 8) aCmd = -vf / DT * 0.2;          // parking brake
  const accelSide = aCmd >= 0 ? 1 : -1;
  const sameDir = vf * accelSide >= 0;                                                   // engine chal raha (brake nahi)
  const engLim = sameDir ? (accelSide > 0 ? Math.min(P.enginePeakAccel, P.enginePower / Math.max(Math.abs(vf), 1)) : Math.min(P.enginePeakAccel * 0.6, P.enginePower / Math.max(Math.abs(vf), 1))) : P.brakeAccel;
  aCmd = clamp(aCmd, -engLim, engLim);

  // ---------- TYRES ----------
  const n = P.substeps, h = DT / n, tq = G.track;
  let srAcc = 0;
  for (let s = 0; s < n; s++) {
    const frontFrac = clamp(u.axF * P.cgHeight / (g * G.L), -0.25, 0.25);                // long. weight transfer (accel => front halka)
    const latFrac = clamp(u.ayF * P.cgHeight / (g * tq), -0.35, 0.35);                    // lateral transfer: outer (left, right turn mein) tyre bhaari
    let Fxb = 0, Fyb = 0, Tq = 0, srS = 0;
    for (const w of G.wheels) {
      const q = w.q;
      // load: static + longitudinal transfer (front/rear) + lateral transfer (left/right)
      let Fz = q + (w.steer ? -frontFrac / G.nFw : frontFrac / G.nRw) + (w.y < 0 ? latFrac : -latFrac) / G.nSide;
      Fz = Math.max(0.02 * q, Fz);
      let d = 0;
      if (w.steer) { const t = Math.tan(sa); d = Math.atan2(G.L * t, G.L - w.y * t); }   // Ackermann
      const cd = Math.cos(d), sd = Math.sin(d);
      const vfi = vf - wz * w.y, vri = vr + wz * w.x;
      const vl = vfi * cd + vri * sd, vt = -vfi * sd + vri * cd;
      const alpha = Math.atan2(vt, Math.abs(vl) + P.lowSpeed);
      const N = Fz * g, cap = mu * N;
      let Fy = -cap * Math.sin(P.tyreC * Math.atan(P.tyreB * alpha));
      const fyMax = Math.abs(vt) * q / h; if (Math.abs(Fy) > fyMax) Fy = Math.sign(Fy) * fyMax;   // ek substep mein side velocity ulti nahi hogi (stable)
      const Fxc = aCmd * q;
      const avail = Math.sqrt(Math.max(0, cap * cap - Fy * Fy));                          // friction circle
      const Fx = clamp(Fxc, -avail, avail);
      srS += clamp((Fxc - Fx) / (cap + 1e-6), -1, 1) * q;
      const Fbx = Fx * cd - Fy * sd, Fby = Fx * sd + Fy * cd;
      Fxb += Fbx; Fyb += Fby; Tq += w.x * Fby - w.y * Fbx;
    }
    // resistance (aero + rolling) body par
    Fxb -= resist(vf); Fyb -= P.dragCoef * 3 * vr * Math.abs(vr);
    const axw = Fxb * fx - Fyb * fy, ayw = Fxb * fy + Fyb * fx;
    u.vx += axw * h; u.vy += ayw * h;
    wz += Tq / (G.rg * G.rg) * h;
    a += wz * h; fx = Math.cos(a); fy = Math.sin(a);
    vf = u.vx * fx + u.vy * fy; vr = -u.vx * fy + u.vy * fx;
    u.axF += ((Fxb) - u.axF) * Math.min(1, h * 9); u.ayF += ((vf * wz) - u.ayF) * Math.min(1, h * 9);
    srAcc += srS;
  }
  u.a = angDiff(a, 0); u.wz = Math.abs(wz) < 0.002 ? 0 : wz;
  const vmax = T.speed * PHYS.maxSpeedMul, vlen = Math.hypot(u.vx, u.vy);
  if (vlen > vmax) { u.vx *= vmax / vlen; u.vy *= vmax / vlen; }
  if (!moving && vlen < PHYS.parkSpeed) { u.vx = 0; u.vy = 0; u.wz = 0; }
  u.sr += (srAcc / n * (aCmd >= 0 ? 1 : -1) - u.sr) * 0.25;

  // body pitch/roll (second-order spring): brake => nose dive (pit>0), mod => body bahar ki taraf jhukti hai (rol)
  const wn = 2 * Math.PI * P.springHz, z = P.springDamp;
  const pitT = -u.axF * P.pitchGain, rolT = -u.ayF * P.rollGain;
  u.pitV += (wn * wn * (pitT - u.pit) - 2 * z * wn * u.pitV) * DT; u.pit += u.pitV * DT;
  u.rolV += (wn * wn * (rolT - u.rol) - 2 * z * wn * u.rolV) * DT; u.rol += u.rolV * DT;
  u.pit = clamp(u.pit, -0.2, 0.2); u.rol = clamp(u.rol, -0.2, 0.2);
}
// client ko jaane wala compact wheel state: [steer*1000, yaw rate*100, wheel slip*100, pitch*1000, roll*1000, reverse]
function whOf(u) {
  if (!u.whInit) return 0;
  return [Math.round(u.sa * 1000), Math.round((u.wz || 0) * 100), Math.round(u.sr * 100), Math.round(u.pit * 1000), Math.round(u.rol * 1000), u.gear < 0 ? 1 : 0];
}

const cellKey = (x, y) => Math.floor(x / 100) * 100000 + Math.floor(y / 100);

function near(hash, x, y, cells, fn) {
  const cx = Math.floor(x / 100), cy = Math.floor(y / 100);
  for (let i = -cells; i <= cells; i++)
    for (let j = -cells; j <= cells; j++) {
      const a = hash.get((cx + i) * 100000 + cy + j);
      if (a) for (const o of a) fn(o);
    }
}

// ================= SERVER-SIDE TRUST CHECKS =================
// Client ke bheje id par bharosa nahi: attack sirf usi unit par jo player ko abhi dikh sakta hai (broadcast ke vis rules jaisa:
// spot / spotAir unit ke vision mein, ya fire/hit se reveal) aur jo cloaked stealth na ho. MARGIN = network latency ki chhoot.
const SEE_MARGIN = 150;
function playerSeesUnit(p, t) {
  if (!FOG.on) return true;
  if (stealthHidden(t, p.id)) return false;
  if (t.reveal && t.reveal[p.id] > tick) return true;
  const fly = !!TYPES[t.type].fly;
  for (const id in units) {
    const u = units[id];
    if (u.owner !== p.id) continue;
    const T = TYPES[u.type];
    if (!(T.spot || (T.spotAir && fly))) continue;
    const r = T.vision + SEE_MARGIN, dx = t.x - u.x, dy = t.y - u.y;
    if (dx * dx + dy * dy <= r * r) return true;
  }
  return false;
}

// ================= HTTP + WS =================
const MIME = { '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.webp': 'image/webp', '.json': 'application/json', '.mp3': 'audio/mpeg' };

const ASSET_ROOT = path.join(__dirname, 'assets');
const readIndex = security.cachedText(path.join(__dirname, 'index.html'));

const server = security.createServer((req, res) => {
  // guardHttp: ban list, per-IP rate limit, GET/HEAD only, Host validation, optional HTTPS redirect. Null => already answered.
  if (!security.guardHttp(req, res)) return;

  let pathname;
  try {
    pathname = decodeURIComponent(new URL(req.url, 'http://localhost').pathname);
  } catch {
    return security.deny(req, res, 400, 'Bad request');
  }

  if (pathname.startsWith('/assets/')) {
    // Path-traversal defence #1: every path segment must match a strict whitelist (no '.', '..', '/', '\\', '%', NUL).
    const parts = pathname.slice('/assets/'.length).split('/');
    const safe = parts.length >= 1 && parts.length <= 3 && parts.every((part) => /^[a-z0-9_-][a-z0-9_.-]*$/i.test(part));
    const mime = MIME[path.extname(parts[parts.length - 1] || '').toLowerCase()];
    if (!safe || !mime) return security.deny(req, res, 404, 'Not found');
    // Defence #2 (inside streamAsset): realpath must stay inside assets/ (blocks symlink escapes), regular files only, streamed.
    return security.streamAsset(req, res, ASSET_ROOT, parts, mime);
  }

  if (pathname !== '/' && pathname !== '/index.html') return security.deny(req, res, 404, 'Not found');

  const html = readIndex();
  if (html === null) return security.deny(req, res, 500, 'Error');
  security.sendHtml(req, res, html); // adds per-response CSP nonce + security headers
});
security.hardenServer(server); // slowloris timeouts, header size, connection caps

// Publish ke liye network settings:
//  - perMessageDeflate: state JSON ~2.8x chhota (browser khud negotiate karta hai, client change nahi), level 1 => ~0.07 ms/msg.
//  - WS_MAX_BUFFER: dheere client ka send-buffer isse bhar jaye to uske liye frame skip (warna lag badhta jaata aur server RAM bhi). env WS_MAX_BUFFER se badlo.
//  - PERF: tick timing ka monitor. env PERF=1 => har 30s log; slow tick (>33ms) hone par apne aap log aata hai.
// Connection limits: max WebSocket connections per IP. Origin allow-list / TRUST_PROXY / bans are handled in security.js (see SECURITY.md).
const MAX_CONN_PER_IP = parseInt(process.env.MAX_CONN_PER_IP || '6', 10);
const connPerIp = new Map();
// Har connection ke commands ka token bucket: cap burst, perSec sustained. Insaan ke liye bahut kam hai (move/attack click ~<10/s).
const CMD_RATE = { cap: 40, perSec: 20, kickAfterDrops: 300 };
const WS_MAX_BUFFER = parseInt(process.env.WS_MAX_BUFFER || String(512 * 1024), 10);
const PERF = { n: 0, step: 0, bc: 0, maxStep: 0, maxBc: 0, slow: 0, skipped: 0, last: Date.now(), always: process.env.PERF === '1' };
const wss = new WebSocketServer({
  server, maxPayload: 4096,
  verifyClient: security.verifyWsClient, // Origin check (cross-site WS hijacking), ban list, handshake rate limit - runs BEFORE the socket is upgraded
  perMessageDeflate: {
    threshold: 1024, concurrencyLimit: 10,
    zlibDeflateOptions: { level: 1 },
    serverNoContextTakeover: true, clientNoContextTakeover: true
  }
});

function ownedBases(playerId) {
  return Object.values(bases).filter((b) => b.owner === playerId);
}

function refreshPrimaryBase(p) {
  if (!p) return;
  const owned = ownedBases(p.id);
  p.baseIds = owned.map((b) => b.id);
  if (!owned.some((b) => b.id === p.baseId)) p.baseId = owned.length ? owned[0].id : null;
}

function groupSummary(playerId) {
  const groups = new Map();
  for (const u of Object.values(units)) {
    if (u.owner !== playerId || !u.groupId) continue;
    let g = groups.get(u.groupId);
    if (!g) groups.set(u.groupId, g = { id: u.groupId, type: u.type, count: 0 });
    g.count++;
  }
  return groups;
}

function groupLimitFor(playerId) {
  return Math.max(1, ownedBases(playerId).length * GROUP_RULES.slotsPerBase);
}

function maxMembersForType(type) {
  const configured = Number(TYPES[type] && TYPES[type].groupMax);
  return Number.isFinite(configured) && configured >= 1
    ? Math.min(GROUP_RULES.maxMembers, Math.floor(configured))
    : GROUP_RULES.maxMembers;
}

function canAllocateUnitGroup(playerId, type) {
  if (TYPES[type] && TYPES[type].groupable === false) return true;
  const maxMembers = maxMembersForType(type);
  const groups = groupSummary(playerId);
  for (const g of groups.values()) if (g.type === type && g.count < maxMembers) return true;
  return groups.size < groupLimitFor(playerId);
}

function allocateGroupId(playerId, type) {
  if (TYPES[type] && TYPES[type].groupable === false) return 0;
  const maxMembers = maxMembersForType(type);
  const groups = groupSummary(playerId);
  const compatible = [...groups.values()]
    .filter((g) => g.type === type && g.count < maxMembers)
    .sort((a, b) => a.count - b.count || a.id - b.id);
  if (compatible.length) return compatible[0].id;
  if (groups.size >= groupLimitFor(playerId)) return null;
  return nextGroupId++;
}

function killPlayer(p) {
  if (!p || !p.alive) return;
  p.alive = false;
  p.queue = [];
  for (const id in units) if (units[id].owner === p.id) delete units[id];

  for (const id in bases) {
    const b = bases[id];
    if (b.owner !== p.id) continue;
    if (b.siteId) {
      b.owner = 0;
      b.type = b.siteType || b.type || 'home';
      b.hp = BASE.hp;
      b.defenseHp = 0;
      b.captureProgress = 0;
    } else {
      stampBase(b, 0);
      delete bases[id];
    }
  }

  p.baseId = null;
  p.baseIds = [];
}

function removeBase(b) {
  if (!b || !bases[b.id]) return;
  const oldOwner = b.owner;
  stampBase(b, 0);
  if (b.siteId) {
    const site = baseSites.find((s) => s.id === b.siteId);
    if (site) site.active = false; // destroyed neutral/captured site can return after the next spawn interval
  }
  delete bases[b.id];

  const owner = players[oldOwner];
  if (owner && owner.alive) {
    refreshPrimaryBase(owner);
    if (!ownedBases(oldOwner).length) killPlayer(owner);
  }
}
function addNeutralBase(site) {
  if (!site || site.active) return null;
  const id = nextId++;
  const b = {
    id, owner: 0, type: site.type, siteId: site.id, siteType: site.type,
    x: (site.c + 0.5) * TILE, y: (site.r + 0.5) * TILE,
    hp: BASE.hp, defenseHp: 0, r: BASE_R[site.type],
    lv: newBuildLevels(site.type)
  };
  bases[id] = b;
  site.active = true;
  stampBase(b, 1);
  return b;
}
function spawnNeutralBase() {
  const limits = { heli: BASE_SPAWN.maxHeli, home: BASE_SPAWN.maxHome, air: BASE_SPAWN.maxAir };
  const count = (t) => Object.values(bases).filter((b) => b.siteId && b.type === t).length;
  const options = Object.keys(limits).filter((t) =>
    limits[t] - count(t) > 0 && baseSites.some((s) => !s.active && s.type === t));
  if (!options.length) return null;

  const weights = options.map((t) => limits[t] - count(t));
  let roll = rnd() * weights.reduce((a, b) => a + b, 0), type = options[0];
  for (let i = 0; i < options.length; i++) { if ((roll -= weights[i]) < 0) { type = options[i]; break; } }

  const available = baseSites.filter((s) => !s.active && s.type === type);
  const site = available[Math.floor(rnd() * available.length)];
  const b = addNeutralBase(site);
  const label = { heli: 'HELI', home: 'NORMAL', air: 'AIR' }[type];
  if (b) noteAll('Naya neutral ' + label + ' base map par aaya! Minimap par dekho aur APC se capture karo.');
  return b;
}


function newUnit(p, type, x, y, a) {
  const T = TYPES[type], groupId = allocateGroupId(p.id, type);
  if (groupId == null) return null;
  const id = nextId++;
  units[id] = {
    id, owner: p.id, type, groupId, gseq: id, x, y, vx: 0, vy: 0, a, ta: a,
    hp: T.hp, tx: x, ty: y, move: false, target: null, captureTarget: null,
    captureProgress: 0, auto: false, cd: 0, stuck: 0, path: null, pi: 0,
    pg: null, pend: false, pt: 0, gx: 0, gy: 0, dvx: 0, dvy: 0, z: 0
  };
  return units[id];
}

// ---------- Stealth detection ----------
// Har tick: har stealth unit ke liye u.seen[pid] (kis player ko dikh raha hai) aur u.st:
//   0 = stealth off (ground/takeoff) | 1 = cloaked (kisi enemy ko nahi dikhta) | 2 = exposed (detector / fire / hit se dikh raha)
function updateStealth(list, hash) {
  if (!STEALTH.enabled) return;
  const maxDet = 400;
  for (const u of list) {
    const T = TYPES[u.type];
    if (!T.stealth) continue;
    if (u.hp <= 0 || (u.z || 0) < STEALTH.minZ || !(u.jstate >= JS.CLIMB)) { u.st = 0; u.seen = null; u.exposed = false; continue; }
    const seen = {};
    near(hash, u.x, u.y, Math.ceil(maxDet / 100), (o) => {
      if (o.owner === u.owner || o.hp <= 0) return;
      const r = Math.max(TYPES[o.type].detect || 0, STEALTH.visualRange);
      if ((o.x - u.x) ** 2 + (o.y - u.y) ** 2 <= r * r) seen[o.owner] = 1;
    });
    for (const id in bases) {
      const b = bases[id];
      if (b.owner === 0 || b.owner === u.owner) continue;
      const r = STEALTH.baseDetect + b.r;
      if ((b.x - u.x) ** 2 + (b.y - u.y) ** 2 <= r * r) seen[b.owner] = 1;
    }
    let exposed = false;
    if (u.reveal) for (const pid in u.reveal) if (u.reveal[pid] > tick && +pid !== u.owner) { seen[pid] = 2; exposed = true; }
    u.seen = seen; u.exposed = exposed;
    u.st = Object.keys(seen).length ? 2 : 1;
  }
}
// true = stealth unit `u`, player `pid` ko nahi dikh raha (targeting/broadcast mein skip)
function stealthHidden(u, pid) {
  if (!STEALTH.enabled || !u || !TYPES[u.type] || !TYPES[u.type].stealth) return false;
  if (u.owner === pid || !u.st) return false;
  return !(u.seen && u.seen[pid]);
}
// Approach mein enemy detector / base radar ke andar jaane se bachne ke liye heading ko door mod deta hai (target ko chhod kar)
function stealthSteer(u, want, target) {
  if (!STEALTH.enabled) return want;
  let ax = 0, ay = 0;
  const push = (x, y, R) => {
    const dx = u.x - x, dy = u.y - y, d = Math.hypot(dx, dy) || 1, lim = R + STEALTH.avoidMargin;
    if (d < lim) { const w = (lim - d) / lim; ax += dx / d * w; ay += dy / d * w; }
  };
  for (const id in units) {
    const o = units[id];
    if (o.owner === u.owner || o.hp <= 0 || o === target) continue;
    const r = TYPES[o.type].detect || 0;
    if (r >= 120) push(o.x, o.y, r);
  }
  for (const id in bases) {
    const b = bases[id];
    if (b.owner === 0 || b.owner === u.owner || b === target) continue;
    push(b.x, b.y, STEALTH.baseDetect + b.r);
  }
  if (!ax && !ay) return want;
  const wx = Math.cos(want) + ax * 1.8, wy = Math.sin(want) + ay * 1.8;
  return Math.atan2(wy, wx);
}

// ================= JET FIGHTER =================
// Launch : TAXI -> TAKEOFF -> CLIMB -> UTURN -> HOLDING_CIRCLE
// Combat : CRUISE -> ATTACK_PASS -> REPOSITION -> ATTACK_PASS -> ... -> HOLDING_CIRCLE
function setJState(u, st) { u.jstate = st; u.jsTick = tick; u.jsT = 0; }

function jetEdgeHeading(u, want) {
  const m = JET.edgeMargin, x = u.x, y = u.y;
  const out = (x < m && Math.cos(want) < 0) || (x > MAPPX - m && Math.cos(want) > 0) ||
              (y < m && Math.sin(want) < 0) || (y > MAPPX - m && Math.sin(want) > 0);
  return out ? Math.atan2(MAPPX / 2 - y, MAPPX / 2 - x) : want;
}

// Smooth forward flight: yaw-rate aur speed dono accel-limited (jet kabhi hover nahi karta)
function jetFly(u, T, want, speed, forceDir, turnMul) {
  want = jetEdgeHeading(u, want);
  const maxW = T.turn * (turnMul || 1);
  const wDes = forceDir ? forceDir * maxW : clamp(angDiff(want, u.a) * jcfg(u).turnGain, -maxW, maxW);
  u.w = (u.w || 0) + clamp(wDes - (u.w || 0), -jcfg(u).yawAccel * DT, jcfg(u).yawAccel * DT);
  u.a = angDiff(u.a + u.w * DT, 0);
  u.turned = (u.turned || 0) + Math.abs(u.w * DT);
  const dv = speed - u.js, rate = dv < 0 ? T.brake : T.accel;
  u.js = clamp(u.js + clamp(dv, -rate * DT, rate * DT), 0, T.speed);
  u.ta = u.a;
  u.vx = Math.cos(u.a) * u.js;
  u.vy = Math.sin(u.a) * u.js;
}

function jetClimbTo(u, alt) { u.z = Math.min(alt, u.z + alt * DT / JET.climbSeconds); }

function orbitHeading(u, cx, cy, R, dir) {
  const dx = u.x - cx, dy = u.y - cy, d = Math.hypot(dx, dy) || 1;
  if (d > R * 2.4) return Math.atan2(cy - u.y, cx - u.x);
  const tangent = Math.atan2(dy, dx) + dir * Math.PI / 2;
  const e = clamp((d - R) / (R * 0.6), -1, 1);
  return tangent + dir * e * (Math.PI / 2) * 0.85;
}

function jetTargetValid(u) {
  const t = u.jt;
  if (!t) return null;
  const e = t.k === 'b' ? bases[t.id] : units[t.id];
  if (!e || e.owner === u.owner || (t.k === 'b' && e.owner === 0) || e.hp <= 0) return null;
  if (t.k === 'u' && players[e.owner] && !players[e.owner].alive) return null;
  if (t.k === 'u' && stealthHidden(e, u.owner)) return null; // enemy stealth jet cloak ho gaya: lock toot gaya
  return e;
}

const jetPassLimit = (u) => u.autoCmd ? jcfg(u).autoPassLimit : jcfg(u).passLimit;
const jetLaunching = (u) => u.jstate >= JS.TAXI && u.jstate <= JS.UTURN;

// command khatam / cancel / limit: sab firing band, HOLDING_CIRCLE (ya pending target)
function jetEndCommand(u) {
  u.jt = null; u.autoCmd = false; u.passN = 0; u.passShots = 0; u.dest = null;
  u.autoBlock = tick + Math.round(jcfg(u).autoCooldown / DT);
  if (u.pendingTarget) { const t = u.pendingTarget; u.pendingTarget = null; jetBeginAttack(u, t.k, t.id, false); return; }
  setJState(u, JS.HOLDING_CIRCLE);
}

function jetBeginAttack(u, k, id, auto) {
  u.jt = { k, id }; u.passN = 0; u.passShots = 0; u.pendingTarget = null; u.dest = null; u.autoCmd = !!auto;
  u.nextPassTick = 0;
  setJState(u, JS.CRUISE);
}

function jetStartPass(u, e) {
  if (u.jstate === JS.ATTACK_PASS) return false; // pehla pass complete hone se pehle naya pass nahi
  const dx = e.x - u.x, dy = e.y - u.y, d = Math.hypot(dx, dy) || 1;
  u.passN = (u.passN || 0) + 1;
  u.passShots = 0;
  u.passPhase = 0;
  u.passId = ++jetPassSeq;
  u.passDx = dx / d; u.passDy = dy / d;
  u.passEx = clamp(e.x + u.passDx * jcfg(u).passOverrun, 80, MAPPX - 80);
  u.passEy = clamp(e.y + u.passDy * jcfg(u).passOverrun, 80, MAPPX - 80);
  setJState(u, JS.ATTACK_PASS);
  return true;
}

function jetEnterReposition(u, e) {
  if (u.jstate !== JS.REPOSITION) { u.repoStartTick = tick; setJState(u, JS.REPOSITION); }
  u.repoSide = -(u.repoSide || 1);   // har reposition par side badalti hai (racetrack pattern)
  u.repoPhase = 0;                   // 0 = target se door jao, 1 = wapas target ki taraf mudo
}

// Pass complete: firing band; phir REPOSITION ya HOLDING_CIRCLE
function jetCompletePass(u) {
  if (u.jstate !== JS.ATTACK_PASS) return;
  u.passShots = 0;
  u.nextPassTick = tick + Math.round(jcfg(u).passCooldown / DT);
  if (u.pendingTarget) { jetEndCommand(u); return; }
  const e = jetTargetValid(u);
  if (e && u.passN < jetPassLimit(u)) jetEnterReposition(u, e);
  else jetEndCommand(u);
}

// ---------- Jet homing missiles ----------
// Jet pylon se missile chhodta hai (u.a heading se), phir missile har tick apna target dekh kar turnRate ke andar-andar
// direction badalta hai (lead pursuit). Target mar jaye to nearest enemy dhoondta hai; fuel (life) khatam ya hit par blast.
function jetFireMissiles(u, T, e) {
  if (missiles.length >= MG.maxActive) return;
  const c = Math.cos(u.a), s = Math.sin(u.a);
  const n = Math.max(1, Math.floor(MG.salvo));
  const sp0 = Math.max(MG.speedStart, (u.js || 0) * 0.9);
  const tk = u.jt ? u.jt.k : 'u', tid = u.jt ? u.jt.id : e.id;
  let mx = 0, my = 0;
  const amb = T.stealth && stealthHidden(u, e.owner) ? STEALTH.ambushMul : 1; // cloaked first strike
  for (let i = 0; i < n; i++) {
    const side = n === 1 ? (u.pylon = -(u.pylon || 1)) : (i % 2 === 0 ? -1 : 1);
    const x = u.x + c * MG.noseOffset - s * side * MG.pylonOffset, y = u.y + s * MG.noseOffset + c * side * MG.pylonOffset;
    mx += x / n; my += y / n;
    missiles.push({ id: ++missileSeq, x, y, a: u.a, sp: sp0, z: u.z || 0, owner: u.owner, unitId: u.id, tk, tid, life: MG.life, age: 0, mul: amb });
  }
  u.reveal = u.reveal || {}; u.reveal[e.owner] = tick + 150;
  e.reveal = e.reveal || {}; e.reveal[u.owner] = tick + 150;
  ev('mf', Math.round(mx), Math.round(my), Math.round((u.z || 0) * 10), Math.round(u.a * 100));
}

function missileTarget(m) {
  const e = m.tk === 'b' ? bases[m.tid] : units[m.tid];
  if (!e || e.owner === m.owner || (m.tk === 'b' && e.owner === 0) || e.hp <= 0) return null;
  if (m.tk === 'u' && players[e.owner] && !players[e.owner].alive) return null;
  if (m.tk === 'u' && stealthHidden(e, m.owner)) return null; // target cloak hua: missile lock kho deta hai
  return e;
}

function missileRetarget(m, hash) {
  let best = null, bd = MG.retargetRadius;
  near(hash, m.x, m.y, Math.ceil(MG.retargetRadius / 100), (o) => {
    if (o.owner === m.owner || o.hp <= 0) return;
    if (m.airOnly && !TYPES[o.type].fly) return; // SAM: sirf air target
    if (players[o.owner] && !players[o.owner].alive) return;
    if (stealthHidden(o, m.owner)) return;
    const d = Math.hypot(o.x - m.x, o.y - m.y);
    if (d < bd) { bd = d; best = { k: 'u', id: o.id, e: o }; }
  });
  if (!m.airOnly) for (const id in bases) {
    const b = bases[id];
    if (b.owner === m.owner || b.owner === 0 || b.hp <= 0) continue;
    const d = Math.hypot(b.x - m.x, b.y - m.y) - b.r;
    if (d < bd) { bd = d; best = { k: 'b', id: b.id, e: b }; }
  }
  return best;
}

function segDist(px, py, ax, ay, bx, by) {
  const dx = bx - ax, dy = by - ay, l2 = dx * dx + dy * dy;
  const t = l2 > 0 ? clamp(((px - ax) * dx + (py - ay) * dy) / l2, 0, 1) : 0;
  return Math.hypot(px - (ax + t * dx), py - (ay + t * dy));
}

function missileDetonate(m, hitE, hash) {
  const R = MG.blastRadius, shooter = units[m.unitId];
  near(hash, m.x, m.y, Math.ceil(R / 100) + 1, (o) => {
    if (o.owner === m.owner || o.hp <= 0) return;
    if (m.airOnly && !TYPES[o.type].fly) return;
    const To = TYPES[o.type], d = Math.hypot(o.x - m.x, o.y - m.y);
    let dmg = 0;
    if (o === hitE) dmg = MG.damage * (m.mul || 1);
    else if (d <= To.r + R) dmg = MG.splashDamage * (m.mul || 1) * (1 - clamp((d - To.r) / R, 0, 1));
    if (dmg <= 0) return;
    dealUnitDamage(o, dmg);
    if (shooter) { shooter.reveal = shooter.reveal || {}; shooter.reveal[o.owner] = tick + 150; }
    o.reveal = o.reveal || {}; o.reveal[m.owner] = tick + 150;
  });
  if (!m.airOnly) for (const id in bases) {
    const b = bases[id];
    if (b.owner === m.owner || b.owner === 0) continue;
    const d = Math.hypot(b.x - m.x, b.y - m.y) - b.r;
    let dmg = 0;
    if (b === hitE) dmg = MG.damage * (m.mul || 1);
    else if (d <= R) dmg = MG.splashDamage * (m.mul || 1) * (1 - clamp(d / R, 0, 1));
    if (dmg <= 0) continue;
    if ((b.defenseHp || 0) > 0) b.defenseHp = Math.max(0, b.defenseHp - dmg); else b.hp -= dmg;
  }
  ev('mh', Math.round(m.x), Math.round(m.y), Math.round((m.z || 0) * 10));
}

function stepMissiles(hash) {
  for (let i = missiles.length - 1; i >= 0; i--) {
    const m = missiles[i];
    m.age += DT; m.life -= DT;
    let e = missileTarget(m);
    if (!e) { const r = missileRetarget(m, hash); if (r) { m.tk = r.k; m.tid = r.id; e = r.e; } }
    let dist = Infinity, tr = 0;
    if (!e && !m.orphan) { m.orphan = true; m.life = Math.min(m.life, MG.orphanLife); } // target gaya + koi enemy paas nahi: thodi der baad self-destruct
    if (e) {
      tr = e.r || (TYPES[e.type] ? TYPES[e.type].r : 20);
      let tx = e.x, ty = e.y;
      dist = Math.hypot(tx - m.x, ty - m.y);
      if (MG.lead && m.tk === 'u' && (e.vx || e.vy)) {
        const t = clamp(dist / Math.max(m.sp, 1), 0, MG.maxLeadTime);
        tx += (e.vx || 0) * t; ty += (e.vy || 0) * t;
      }
      const want = Math.atan2(ty - m.y, tx - m.x);
      const boost = 1 + MG.terminalBoost * clamp(1 - dist / Math.max(MG.terminalDist, 1), 0, 1);
      const maxTurn = (m.turn || MG.turnRate) * boost * DT;
      m.a = angDiff(m.a + clamp(angDiff(want, m.a), -maxTurn, maxTurn), 0); // direction dynamically target ki taraf
    }
    m.sp = Math.min(m.spMax || MG.speedMax, m.sp + (m.acc || MG.accel) * DT);
    const px = m.x, py = m.y;
    m.x += Math.cos(m.a) * m.sp * DT;
    m.y += Math.sin(m.a) * m.sp * DT;
    // height: jet ki altitude se target ki altitude tak (target par pahunchte-pahunchte barabar)
    const tz = e && m.tk === 'u' ? (e.z || 0) : 0;
    m.z += (tz - m.z) * clamp(m.sp * DT / Math.max(e ? dist : 400, 1), 0, 1);

    let hitE = null;
    if (m.age >= MG.armTime) {
      if (e && segDist(e.x, e.y, px, py, m.x, m.y) <= tr + MG.hitRadius) hitE = e;
      if (!hitE) near(hash, m.x, m.y, 1, (o) => {
        if (hitE || o.owner === m.owner || o.hp <= 0) return;
        if (m.airOnly && !TYPES[o.type].fly) return;
        if (Math.hypot(o.x - m.x, o.y - m.y) < TYPES[o.type].r + MG.hitRadius * 0.5) hitE = o;
      });
      if (!hitE && !m.airOnly) for (const id in bases) {
        const b = bases[id];
        if (b.owner !== m.owner && b.owner !== 0 && Math.hypot(b.x - m.x, b.y - m.y) < b.r + MG.hitRadius * 0.5) { hitE = b; break; }
      }
    }
    const out = m.x < 0 || m.y < 0 || m.x > MAPPX || m.y > MAPPX;
    if (hitE || m.life <= 0 || out) {
      if (out) { m.x = clamp(m.x, 0, MAPPX); m.y = clamp(m.y, 0, MAPPX); }
      missileDetonate(m, hitE, hash);
      missiles.splice(i, 1);
    }
  }
}

function jetFire(u, T, e) {
  if (MG.enabled && MG.replaceGuns) { jetFireMissiles(u, T, e); return; } // missile mode (JSON se on/off)
  const c = Math.cos(u.a), s = Math.sin(u.a), sp = SHELL.speed + Math.max(0, u.js), life = T.range * 1.3 / sp;
  const amb = T.stealth && stealthHidden(u, e.owner) ? STEALTH.ambushMul : 1; // cloaked first strike
  for (const side of [-1, 1]) {
    shells.push({
      x: u.x + c * (T.r + 6) - s * side * 9, y: u.y + s * (T.r + 6) + c * side * 9,
      vx: c * sp, vy: s * sp, life, owner: u.owner, unitId: u.id, dmg: T.dmg * amb
    });
  }
  u.reveal = u.reveal || {}; u.reveal[e.owner] = tick + 150;
  e.reveal = e.reveal || {}; e.reveal[u.owner] = tick + 150;
  ev('f', Math.round(u.x), Math.round(u.y), 'fighter');
}

function jetApplyPending(u) {
  const p = u.pending;
  if (!p) return false;
  u.pending = null;
  if (p.type === 'move') { u.dest = { x: p.x, y: p.y }; u.jt = null; setJState(u, JS.CRUISE); }
  else jetBeginAttack(u, p.k, p.id, false);
  return true;
}

// ---- commands (server message handlers inhe call karte hain) ----
function jetOrderMove(u, x, y) {
  x = clamp(x, 120, MAPPX - 120); y = clamp(y, 120, MAPPX - 120);
  u.pendingTarget = null;
  if (jetLaunching(u)) { u.pending = { type: 'move', x, y }; return; }
  u.jt = null; u.autoCmd = false; u.passN = 0; u.passShots = 0; // chalta hua pass turant cancel
  u.autoBlock = tick + Math.round(JET.autoCooldown / DT);
  u.dest = { x, y };
  setJState(u, JS.CRUISE);
}

function jetOrderAttack(u, k, id) {
  if (jetLaunching(u)) { u.pending = { type: 'attack', k, id }; return; }
  if (u.jstate === JS.ATTACK_PASS) { u.pendingTarget = { k, id }; return; } // pehle current pass complete hoga
  jetBeginAttack(u, k, id, false);
}

function jetOrderStop(u) {
  u.pending = null; u.pendingTarget = null;
  if (jetLaunching(u)) return;
  const R = JET.holdRadius, ang = u.a + JET.orbitDir * Math.PI / 2;
  u.hx = clamp(u.x + Math.cos(ang) * R, 300, MAPPX - 300);
  u.hy = clamp(u.y + Math.sin(ang) * R, 300, MAPPX - 300);
  u.jt = null; u.autoCmd = false; u.passN = 0; u.passShots = 0; u.dest = null;
  u.autoBlock = tick + Math.round(JET.autoCooldown / DT);
  setJState(u, JS.HOLDING_CIRCLE);
}

function jetAutoTarget(u, hash, T) {
  const J = jcfg(u);
  let best = null, bd = J.autoRange;
  near(hash, u.x, u.y, Math.ceil(J.autoRange / 100), (o) => {
    if (o.owner === u.owner || o.hp <= 0) return;
    if (stealthHidden(o, u.owner)) return;
    let d = Math.hypot(o.x - u.x, o.y - u.y);
    if (T.stealth) { const To = TYPES[o.type]; if (To.detect >= 120) d *= 0.5; else if (To.fly) d *= 0.75; } // stealth: pehle detector (SEAD), phir air threat
    if (d < bd) { bd = d; best = { k: 'u', id: o.id }; }
  });
  for (const id in bases) {
    const b = bases[id];
    if (b.owner === u.owner || b.owner === 0) continue;
    const d = Math.hypot(b.x - u.x, b.y - u.y) - b.r;
    if (d < bd) { bd = d; best = { k: 'b', id: b.id }; }
  }
  return best;
}

function jetAI(u, hash) {
  const T = TYPES[u.type];
  const J = jcfg(u);
  if (u.hp <= 0) { u.jstate = JS.NONE; u.vx = 0; u.vy = 0; u.jt = null; u.pending = null; return; } // destroyed: sab logic band
  u.cd -= DT;
  u.jsT = (u.jsT || 0) + DT;
  const alt = T.stealth ? STEALTH.altitude : HELI_FLIGHT_ALTITUDE;
  const rwAng = J.runwayAng, rc = Math.cos(rwAng), rs = Math.sin(rwAng);

  switch (u.jstate) {
    case JS.TAXI: {
      u.z = 0;
      const q = u.taxi && u.taxi[u.ti];
      if (q) { // apron ke waypoints
        const dx = q.x - u.x, dy = q.y - u.y, d = Math.hypot(dx, dy);
        u.js = Math.min(J.taxiSpeed, u.js + J.taxiAccel * DT);
        u.a += clamp(angDiff(Math.atan2(dy, dx), u.a), -J.taxiTurn * DT * 2, J.taxiTurn * DT * 2); u.ta = u.a;
        if (d <= u.js * DT) { u.x = q.x; u.y = q.y; u.ti++; u.vx = 0; u.vy = 0; }
        else { u.vx = dx / d * u.js; u.vy = dy / d * u.js; }
      } else { // runway start: runway ki disha mein ghoomo, phir takeoff
        u.js = 0; u.vx = 0; u.vy = 0;
        u.a += clamp(angDiff(rwAng, u.a), -J.taxiTurn * DT, J.taxiTurn * DT); u.ta = u.a;
        if (Math.abs(angDiff(rwAng, u.a)) < 0.02) setJState(u, JS.TAKEOFF);
      }
      break;
    }
    case JS.TAKEOFF: {
      u.a = u.ta = rwAng; u.z = 0;
      u.js = Math.min(T.speed, u.js + J.takeoffAccel * DT);
      u.vx = rc * u.js; u.vy = rs * u.js;
      const s = (u.x - u.rwx) * rc + (u.y - u.rwy) * rs; // runway pe tay ki hui doori
      if (u.js >= J.rotateSpeed || s >= J.runwayLen * J.liftoffMaxFrac) {
        setJState(u, JS.CLIMB);
        ev('j', Math.round(u.x), Math.round(u.y), 'jet');
      }
      break;
    }
    case JS.CLIMB: {
      u.a = u.ta = rwAng;
      const dv = J.climbSpeed - u.js;
      u.js = clamp(u.js + clamp(dv, -T.brake * DT, T.accel * DT), 0, T.speed);
      u.vx = rc * u.js; u.vy = rs * u.js;
      jetClimbTo(u, alt);
      if (u.z >= J.uturnZ) { setJState(u, JS.UTURN); u.turned = 0; u.w = 0; }
      break;
    }
    case JS.UTURN: {
      jetClimbTo(u, alt);
      let gx = u.hx, gy = u.hy;
      if (u.pending) { gx = u.pending.x != null ? u.pending.x : gx; gy = u.pending.y != null ? u.pending.y : gy; }
      const br = Math.atan2(gy - u.y, gx - u.x), rel = Math.abs(angDiff(br, u.a));
      if (u.turned > J.uturnMinTurn && rel < J.uturnAlign) {
        if (!jetApplyPending(u)) setJState(u, JS.HOLDING_CIRCLE);
        jetFly(u, T, br, J.holdSpeed);
      } else {
        jetFly(u, T, br, J.climbSpeed, J.uturnDir); // pehle fixed disha mein U-turn
      }
      break;
    }
    case JS.HOLDING_CIRCLE: {
      jetClimbTo(u, alt);
      const R = J.holdRadius + (u.id % 3) * J.holdSpread;
      jetFly(u, T, orbitHeading(u, u.hx, u.hy, R, J.orbitDir), J.holdSpeed, 0, J.holdTurnMul);
      if (J.autoEngage && tick >= (u.autoBlock || 0) && (tick + u.id) % 8 === 0) {
        const t = jetAutoTarget(u, hash, T);
        if (t) jetBeginAttack(u, t.k, t.id, true);
      }
      break;
    }
    case JS.CRUISE: {
      jetClimbTo(u, alt);
      if (u.jt) {
        const e = jetTargetValid(u);
        if (!e) { jetEndCommand(u); break; }
        const d = Math.hypot(e.x - u.x, e.y - u.y), br = Math.atan2(e.y - u.y, e.x - u.x);
        const err = Math.abs(angDiff(br, u.a));
        if (d < J.minEntry) { jetEnterReposition(u, e); break; }
        if (d <= J.entryDist && err <= J.entryAngle && tick >= (u.nextPassTick || 0)) { jetStartPass(u, e); break; }
        jetFly(u, T, T.stealth ? stealthSteer(u, br, e) : br, J.cruiseSpeed);
      } else if (u.dest) {
        const d = Math.hypot(u.dest.x - u.x, u.dest.y - u.y);
        if (d < J.holdArrive) { u.hx = u.dest.x; u.hy = u.dest.y; u.dest = null; setJState(u, JS.HOLDING_CIRCLE); }
        else { const wd = Math.atan2(u.dest.y - u.y, u.dest.x - u.x); jetFly(u, T, T.stealth ? stealthSteer(u, wd, null) : wd, J.cruiseSpeed); }
      } else setJState(u, JS.HOLDING_CIRCLE);
      break;
    }
    case JS.ATTACK_PASS: {
      jetClimbTo(u, alt);
      const e = jetTargetValid(u);
      if (!e) { jetCompletePass(u); break; }                     // target destroyed / invalid
      u.passT = (u.passT || 0) + DT;
      if (u.jsT >= J.passMaxTime) { jetCompletePass(u); break; } // max duration
      const px = u.passEx - u.x, py = u.passEy - u.y;
      if (Math.hypot(px, py) < J.waypointRadius || px * u.passDx + py * u.passDy <= 0) { jetCompletePass(u); break; } // pass-end waypoint
      const dxT = e.x - u.x, dyT = e.y - u.y, dT = Math.hypot(dxT, dyT), br = Math.atan2(dyT, dxT);
      if (u.passPhase === 0 && dT <= J.commitDist) u.passPhase = 1;
      jetFly(u, T, u.passPhase === 0 ? (T.stealth ? stealthSteer(u, br, e) : br) : Math.atan2(py, px), J.passSpeed);
      // fire: transition wale tick par nahi, cooldown + cone + range + shot limit
      const tr = e.r || TYPES[e.type].r;
      const mis = MG.enabled && MG.replaceGuns; // missile mode: range/cone/shots JSON gameplay se
      const cone = mis ? MG.launchCone : clamp(Math.atan2(tr + SHELL.hitr, Math.max(dT, 1)) * 0.8, J.fireConeMin, J.fireConeMax);
      if (tick > u.jsTick && u.cd <= 0 && u.passShots < (mis ? MG.perPass : J.maxShotsPerPass) &&
          dT - tr <= (mis ? MG.launchRange : T.range) && Math.abs(angDiff(br, u.a)) < cone) {
        jetFire(u, T, e);
        u.passShots++;
        u.cd = mis ? MG.cooldown : T.cd;
      }
      break;
    }
    case JS.REPOSITION: {
      jetClimbTo(u, alt);
      const e = jetTargetValid(u);
      if (!e || tick - u.repoStartTick > J.repoMaxTime / DT) { jetEndCommand(u); break; }
      const dT = Math.hypot(e.x - u.x, e.y - u.y), br = Math.atan2(e.y - u.y, e.x - u.x);
      if (u.repoPhase === 0) {
        // target se door, thoda side ki taraf muda hua udo; repoDist par pahunch ke wapas mudo
        const away = dT < 120 ? u.a : Math.atan2(u.y - e.y, u.x - e.x);
        jetFly(u, T, away + u.repoSide * J.repoTurn, J.cruiseSpeed);
        if (dT >= J.repoDist && u.jsT >= J.repoMinTime) u.repoPhase = 1;
      } else {
        jetFly(u, T, T.stealth ? stealthSteer(u, br, e) : br, J.cruiseSpeed);
        const err = Math.abs(angDiff(br, u.a));
        const recloaked = !(T.stealth && STEALTH.recloakWait && u.exposed); // hit-and-run: cloak wapas aane tak dobara strike nahi
        if (dT < J.minEntry) jetEnterReposition(u, e);
        else if (recloaked && dT <= J.entryDist && err <= J.entryAngle && tick >= (u.nextPassTick || 0)) jetStartPass(u, e);
      }
      break;
    }
    default:
      u.jstate = JS.HOLDING_CIRCLE;
  }
}

function spawnUnit(p, type, fromBaseId) {
  const T = TYPES[type];
  if (!T || !p || !p.alive) return false;
  const b = bases[fromBaseId || p.baseId];
  if (!b || b.owner !== p.id || !canProduceAt(b.type, T.at)) return false;

  if (T.jet) {
    // ek base ke hangar/taxiway/runway par ek waqt mein ek hi jet
    for (const id in units) {
      const o = units[id];
      if (o.jet && o.jb === b.id && o.jstate >= JS.TAXI && o.jstate <= JS.TAKEOFF) return false;
    }
    const path = JET.taxiPath.map((q) => ({ x: b.x + q.x, y: b.y + q.y }));
    const px = b.x + JET.runway.sx, py = b.y + JET.runway.sy;          // runway start
    const first = path[0], next = path[1] || { x: px, y: py };
    const u = newUnit(p, type, first.x, first.y, Math.atan2(next.y - first.y, next.x - first.x));
    if (!u) return false;
    Object.assign(u, {
      jet: true, js: 0, w: 0, z: 0, turned: 0, jb: b.id, rwx: px, rwy: py,
      taxi: path.slice(1).concat({ x: px, y: py }), ti: 0,
      hx: clamp(b.x + JET.hold.x, 300, MAPPX - 300), hy: clamp(b.y + JET.hold.y, 300, MAPPX - 300),
      jt: null, pending: null, pendingTarget: null, passN: 0, passShots: 0, repoSide: 1, nextPassTick: 0
    });
    setJState(u, JS.TAXI);
    return true;
  }

  if (T.fly) {
    const gx = b.x + HELI_HATCH.x;
    const gy = b.y + HELI_HATCH.y;
    const n = heliN++ % 8;
    const u = newUnit(p, type, gx, gy, Math.PI / 2);
    if (!u) return false;
    u.z = 0;
    u.takeoff = true;
    u.airborne = false;
    u.tx = gx + ((n % 4) - 1.5) * 42;
    u.ty = gy + HELI_EXIT_DISTANCE + Math.floor(n / 4) * 42;
    u.move = true;
    return true;
  }

  // TANK SPAWN pad khali ho tabhi agli gaadi
  const x = b.x + HOME_PAD.x, y = b.y + HOME_PAD.y;
  for (const id in units) {
    const o = units[id];
    if (!TYPES[o.type].fly && Math.hypot(o.x - x, o.y - y) < T.r + TYPES[o.type].r + 20) return false;
  }
  const path = HOME_EXIT.map((q) => ({ x: b.x + q.x, y: b.y + q.y }));
  const u = newUnit(p, type, x, y, Math.atan2(path[0].y - y, path[0].x - x));
  if (!u) return false;
  const out = path[path.length - 1], n = exitN++ % 6;
  u.exitPath = path; u.exitI = 0;
  // bahar aane ke baad parking point (khali jagah)
  const px = out.x + ((n % 3) - 1) * 55, py = out.y + 50 + Math.floor(n / 3) * 55;
  u.tx = freeAt(px, py, T.r) ? px : out.x;
  u.ty = freeAt(px, py, T.r) ? py : out.y;
  u.move = true;
  return true;
}

// Base ke andar se ramp tak scripted drive: footprint blocked hai isliye yahan AI/collision nahi chalta
function stepExit(u) {
  const q = u.exitPath[u.exitI], dx = q.x - u.x, dy = q.y - u.y, d = Math.hypot(dx, dy);
  const sp = Math.min(HOME_EXIT_SPEED, TYPES[u.type].speed), stepLen = sp * DT;
  const a = Math.atan2(dy, dx), turn = (TYPES[u.type].turn || 4) * DT;
  u.a += clamp(angDiff(a, u.a), -turn, turn);
  u.ta = u.a; u.cd -= DT;
  if (d <= stepLen) {
    u.x = q.x; u.y = q.y;
    if (++u.exitI >= u.exitPath.length) { u.exitPath = null; u.vx = 0; u.vy = 0; u.dvx = 0; u.dvy = 0; resetNav(u); return; }
  } else {
    u.x += dx / d * stepLen; u.y += dy / d * stepLen;
  }
  u.vx = dx / (d || 1) * sp; u.vy = dy / (d || 1) * sp; u.dvx = u.vx; u.dvy = u.vy;
}

function orderCapture(u, b) {
  if (!u || !TYPES[u.type].capture || !b || b.owner === u.owner) return false;
  u.captureTarget = b.id;
  u.captureProgress = 0;
  u.captureNoticeAt = 0;
  u.target = null;
  u.auto = false;
  u.move = true;
  u.tx = b.x;
  u.ty = b.y;
  resetNav(u);
  return true;
}

function captureBlockReason(u, b) {
  if (b.owner === 0) return null;
  if ((b.defenseHp || 0) > 0 || b.hp > BASE.hp * CAPTURE_RULES.enemyHpFraction) {
    return 'Enemy base ki HP 35% ya usse kam karo, phir APC se capture karo.';
  }

  const defender = Object.values(units).find((o) =>
    o.owner === b.owner && TYPES[o.type].dmg > 0 &&
    Math.hypot(o.x - b.x, o.y - b.y) <= CAPTURE_RULES.contestedRadius
  );

  if (defender) return 'Enemy fighting unit ' + defender.type + ' base ke 420 px ke andar hai. Pehle area clear karo.';
  return null;
}

function captureBase(u, b) {
  if (!u || !b || !TYPES[u.type].capture || b.owner === u.owner) return false;
  const oldOwner = b.owner;
  const oldPlayer = players[oldOwner];
  const newPlayer = players[u.owner];

  b.owner = u.owner;
  b.hp = Math.max(b.hp, BASE.hp * 0.4);
  b.defenseHp = 0;

  delete units[u.id];
  refreshPrimaryBase(oldPlayer);
  refreshPrimaryBase(newPlayer);
  ev('c', Math.round(b.x), Math.round(b.y), 'base', u.owner, oldOwner);

  if (oldPlayer && oldPlayer.alive && !ownedBases(oldOwner).length) killPlayer(oldPlayer);
  return true;
}

function mergeUnitGroups(p, ids, targetId) {
  const target = units[targetId];
  if (!target || target.owner !== p.id || TYPES[target.type].groupable === false || !target.groupId) return false;
  const chosen = [...new Set(ids)].map((id) => units[id]).filter((u) => u && u.owner === p.id);
  if (!chosen.length || chosen.some((u) => u.type !== target.type || TYPES[u.type].groupable === false || !u.groupId)) return false;

  const sourceGroupIds = new Set(chosen.map((u) => u.groupId));
  const groupId = target.groupId;
  let count = 0;

  for (const u of Object.values(units)) {
    if (u.owner === p.id && (u.groupId === groupId || sourceGroupIds.has(u.groupId))) count++;
  }

  if (count > maxMembersForType(target.type)) {
    note(p, target.type === 'mi24' ? 'Mi 24 Hind group maximum is 3 helicopters.' : target.type === 'prachand' ? 'HAL Prachand group maximum is ' + maxMembersForType('prachand') + ' helicopters.' : 'Group size limit reached.');
    return false;
  }
  // merge: jo units dusre group se aaye wo ab "last added" hain (apne purane order mein, target group ke sabhi members ke baad)
  const moved = Object.values(units).filter((u) => u.owner === p.id && sourceGroupIds.has(u.groupId) && u.groupId !== groupId).sort((a, b) => (a.gseq || a.id) - (b.gseq || b.id));
  for (const u of moved) u.gseq = nextId++;
  for (const u of Object.values(units)) if (u.owner === p.id && sourceGroupIds.has(u.groupId)) { u.groupId = groupId; u.joined = true; }
  return true;
}

// ================= PLAYER CREATE / COMMAND HANDLER (insaan players) =================
function createPlayer(ws, opts) {
  const freeSlots = spawnSlots.map((s, index) => ({ s, index })).filter((item) => !item.s.used);
  if (!freeSlots.length) return null;

  let chosenSlot = freeSlots[Math.floor(Math.random() * freeSlots.length)];
  if (opts && opts.farFrom) {
    // bot: dusre players ke base se sabse door wala slot (top aadhe me se random)
    const others = Object.values(bases).filter((x) => x.owner && !x.siteId);
    const score = (it) => others.length ? Math.min(...others.map((o) => Math.hypot(o.x - (it.s.c + 0.5) * TILE, o.y - (it.s.r + 0.5) * TILE))) : 0;
    const ranked = freeSlots.map((it) => ({ it, sc: score(it) })).sort((p1, p2) => p2.sc - p1.sc);
    chosenSlot = ranked[Math.floor(Math.random() * Math.max(1, Math.ceil(ranked.length / 2)))].it;
  }
  const slot = chosenSlot.index, sp = chosenSlot.s;
  sp.used = true;

  const id = nextPlayerId++;
  const base = {
    id: nextId++, owner: id, type: 'home',
    x: (sp.c + 0.5) * TILE, y: (sp.r + 0.5) * TILE,
    hp: BASE.hp, defenseHp: BASE.defenseHp, r: BASE_R.home,
    lv: newBuildLevels('home')
  };
  bases[base.id] = base;
  stampBase(base, 1);

  const p = {
    id, ws, slot, color: 'hsl(' + (id * 67 % 360) + ',80%,55%)',
    name: 'PLAYER' + id, res: { ...ECON.startRes }, titanium: ECON.startTitanium, queue: [], alive: true,
    baseId: base.id, baseIds: [base.id], known: new Map(), tc: 0, rl: CMD_RATE.cap, rlT: Date.now(), rlDrops: 0
  };
  players[id] = p;
  return p;
}

function removePlayer(p) {
  if (!p) return;
  killPlayer(p);
  if (spawnSlots[p.slot]) spawnSlots[p.slot].used = false;
  delete players[p.id];
}

function handleCommand(p, d) {
  if (!d || typeof d !== 'object' || Array.isArray(d)) return;
  const id = p.id;

  const mine = (uid) => {
    const u = units[uid];
    return (u && u.owner === id && p.alive) ? u : null;
  };
  // Tank / heli group ka koi ek member (leader) order de to poora group saath chalta hai
  const withHeliGroups = (ids) => {
    const set = new Set();
    for (const uid of ids) {
      const u = mine(uid);
      if (!u) continue;
      set.add(u.id);
      const T = TYPES[u.type];
      if (u.groupId && T.formation) for (const o of Object.values(units)) if (o.owner === id && o.groupId === u.groupId) set.add(o.id);
    }
    return [...set];
  };


  if (d.type === 'move' && Array.isArray(d.ids)) {
    const x = Number(d.x), y = Number(d.y);
    if (!isFinite(x) || !isFinite(y)) return;
    const dx0 = clamp(x, 0, MAPPX), dy0 = clamp(y, 0, MAPPX);

    const ids = withHeliGroups(d.ids.slice(0, 100));
    const byGroup = new Map(), others = [];
    for (const uid of ids) {
      const u = mine(uid);
      if (!u) continue;
      if (TYPES[u.type].formation && u.groupId) {
        if (!byGroup.has(u.groupId)) byGroup.set(u.groupId, []);
        byGroup.get(u.groupId).push(u);
      } else others.push(u);
    }

    // Formation groups (tank + heli): sirf LEADER ko destination milti hai, baaki units formation mein usse follow karte hain.
    // Ek se zyada group select hon to unke formation side by side lagte hain (overlap nahi).
    const plans = [...byGroup.values()].map((members) => {
      const T = TYPES[members[0].type];
      return { members, leader: lowestId(members), ext: formationLayout(members.length, spacingFor(T)).ext };
    });
    let cx = 0, cy = 0, cn = 0;
    for (const pl of plans) for (const u of pl.members) { cx += u.x; cy += u.y; cn++; }
    if (cn) { cx /= cn; cy /= cn; }
    const heading = cn && Math.hypot(dx0 - cx, dy0 - cy) > 40 ? Math.atan2(dy0 - cy, dx0 - cx) : -Math.PI / 2;
    const rx = -Math.sin(heading), ry = Math.cos(heading);
    let lat = -(plans.reduce((s, pl) => s + 2 * pl.ext, 0) + FORM.groupGap * Math.max(0, plans.length - 1)) / 2;
    for (const pl of plans) {
      lat += pl.ext;
      let tx = clamp(dx0 + rx * lat, 0, MAPPX), ty = clamp(dy0 + ry * lat, 0, MAPPX);
      lat += pl.ext + FORM.groupGap;
      const L = pl.leader;
      if (!TYPES[L.type].fly && !freeAt(tx, ty, 16)) {
        const f = nearestFree(Math.floor(tx / TILE), Math.floor(ty / TILE));
        if (f) { tx = (f[0] + .5) * TILE; ty = (f[1] + .5) * TILE; }
      }
      if (pl.members.length > 1) {
        let gx = 0, gy = 0;
        for (const u of pl.members) { gx += u.x; gy += u.y; }
        gx /= pl.members.length; gy /= pl.members.length;
        const st = getFormState(L.groupId, L);
        st.heading = Math.hypot(tx - gx, ty - gy) > 40 ? Math.atan2(ty - gy, tx - gx) : heading;
        st.reslot = true;
        if (!TYPES[L.type].fly) { st.turnWait = true; st.turnT = 0; } // pehle sab ghoomo, phir chalo
      }
      for (const u of pl.members) {
        u.joined = true;
        u.captureTarget = null;
        u.captureProgress = 0;
        u.auto = false;
        u.target = null;
        u.move = false;
        if (u === L) { u.tx = tx; u.ty = ty; u.move = true; }
        resetNav(u);
      }
    }

    let gridK = 0; // baaki units (scout/APC/jet) pehle jaisa grid use karte hain
    for (const u of others) {
      let tx = clamp(x + ((gridK % 5) - 2) * 30, 0, MAPPX);
      let ty = clamp(y + Math.floor(gridK / 5) * 30, 0, MAPPX);
      gridK++;

      if (TYPES[u.type].jet) { jetOrderMove(u, tx, ty); continue; }

      if (!TYPES[u.type].fly && !freeAt(tx, ty, 16)) {
        const f = nearestFree(Math.floor(tx / TILE), Math.floor(ty / TILE));
        if (f) { tx = (f[0] + .5) * TILE; ty = (f[1] + .5) * TILE; }
      }

      u.tx = tx;
      u.ty = ty;
      u.captureTarget = null;
      u.captureProgress = 0;
      u.move = true;
      u.target = null;
      u.auto = false;
      resetNav(u);
    }

  } else if (d.type === 'chunks' && Array.isArray(d.l)) {
    // client ne jo map chunks maange (index = cy * CHN + cx) wo bhejo. Ek baar mein max 40.
    const out = [];
    for (const k of d.l.slice(0, 40)) {
      const i = Number(k) | 0;
      if (i < 0 || i >= CHN * CHN) continue;
      const x0 = (i % CHN) * CS, y0 = Math.floor(i / CHN) * CS, w = Math.min(CS, N - x0), h = Math.min(CS, N - y0);
      const buf = Buffer.alloc(CS * CS);
      for (let r = 0; r < h; r++) buf.set(grid.subarray(gi(x0, y0 + r), gi(x0, y0 + r) + w), r * CS);
      out.push([i, buf.toString('base64')]);
    }
    if (out.length && p.ws && p.ws.readyState === 1) p.ws.send(JSON.stringify({ type: 'chunks', c: out }));

  } else if (d.type === 'group') {
    const ids = Array.isArray(d.ids) ? d.ids.slice(0, 100).map(Number) : [];
    const targetId = Number(d.targetId);
    mergeUnitGroups(p, ids, targetId);

  } else if (d.type === 'capture' && Array.isArray(d.ids)) {
    const t = bases[Number(d.tid)];
    if (!t || t.owner === id) return;
    let accepted = false;
    d.ids.slice(0, 100).forEach((uid) => {
      const u = mine(uid);
      if (u && TYPES[u.type].capture) accepted = orderCapture(u, t) || accepted;
    });
    if (!accepted) note(p, 'Base capture karne ke liye APC select karo.');

  } else if (d.type === 'attack' && Array.isArray(d.ids)) {
    const k = d.k === 'b' ? 'b' : 'u', tid = Number(d.tid);
    const t = k === 'b' ? bases[tid] : units[tid];
    if (!t || t.owner === id || (k === 'b' && t.owner === 0)) return;
    if (k === 'u' && !playerSeesUnit(p, t)) return; // fog mein chhupe unit par order nahi (id guess karke map-hack)

    const leaders = formLeaders();
    let cantHit = null;
    withHeliGroups(d.ids.slice(0, 100)).forEach((uid) => {
      const u = mine(uid);
      if (!u) return;
      const TU = TYPES[u.type];
      if (TU.captureOnly) return;
      if (TU.jet) { jetOrderAttack(u, k, tid); return; }
      if (k === 'u' ? !canHitUnit(TU, t) : !canHitBase(TU)) { cantHit = TU; return; }
      u.captureTarget = null;
      u.captureProgress = 0;
      u.auto = false;
      u.move = false;
      // formation group mein sirf leader ko target milta hai; baaki units leader ke saath chalte hain aur wahi fire karte hain
      const lead = TU.formation && u.groupId ? leaders.get(u.groupId) : null;
      u.target = lead && lead !== u ? null : { k, id: tid };
      if (lead) u.joined = true;
      if (lead && !TU.fly) { const fs0 = formState.get(u.groupId); if (fs0) { fs0.turnWait = true; fs0.turnT = 0; } }
      resetNav(u);
    });
    if (cantHit) note(p, cantHit.aa ? 'Anti-Air Tank sirf air units par fire kar sakta hai.' : 'Normal tank / scout air units par fire nahi kar sakte - Anti-Air Tank use karo.');

  } else if (d.type === 'stop' && Array.isArray(d.ids)) {
    withHeliGroups(d.ids.slice(0, 200)).forEach((uid) => {
      const u = mine(uid);
      if (!u) return;
      if (TYPES[u.type].jet) { jetOrderStop(u); return; }
      u.move = false;
      u.target = null;
      u.auto = false;
      u.captureTarget = null;
      u.captureProgress = 0;
      u.tx = u.x;
      u.ty = u.y;
      if (TYPES[u.type].fly) { u.vx = 0; u.vy = 0; } // ground units brake lagakar rukte hain
      resetNav(u);
    });
  } else if (d.type === 'name') {
    const nm = String(security.sanitizeChat(d.text, 14) || '').replace(/[^A-Za-z0-9_]/g, '').toUpperCase().slice(0, 14);
    if (nm) p.name = nm;
  } else if (d.type === 'accel') {
    const b = bases[Number(d.baseId)];
    if (!p.alive || !b || b.owner !== id || !b.lv) return;
    if (d.res === 'cancel') { b.accel = null; note(p, 'Production boost cancel ho gaya.'); return; }
    const rk = String(d.res), hrs = Number(d.hours);
    if (!RES_KEYS.includes(rk) || !ACCEL.costs[hrs]) return;
    const today = Math.floor(Date.now() / 86400000);
    const free = hrs === 1 && rk === 'steel' && p.freeSteelDay !== today;
    const cost = ACCEL.costs[hrs][rk];
    if (!free) {
      if (p.titanium < cost) { note(p, 'Gold kam hai: ' + cost + ' Gold chahiye.'); return; }
      p.titanium -= cost;
    } else p.freeSteelDay = today;
    const nowMs = Date.now(), add = hrs * 3600000;
    if (b.accel && b.accel.res === rk && b.accel.owner === id && b.accel.until > nowMs) b.accel.until += add;
    else b.accel = { res: rk, until: nowMs + add, owner: id };
    note(p, rk + ' ' + ACCEL.mult + 'x boost ' + hrs + ' hour ke liye chalu.');
  } else if (d.type === 'chat') {
    const text = security.sanitizeChat(d.text, 120); // strips control/bidi/zero-width chars, < >, and links (phishing)
    if (!text || tick < (p.chatAt || 0)) return;
    p.chatAt = tick + 20;
    const packet = JSON.stringify({ type: 'chat', from: id, text });
    for (const recipient of Object.values(players)) {
      if (recipient.ws && recipient.ws.readyState === 1) recipient.ws.send(packet);
    }
  } else if (d.type === 'upgrade') {
    const b = bases[Number(d.baseId)], k = Number(d.k);
    if (!p.alive || !b || b.owner !== id || !b.lv || !Number.isInteger(k) || k < 0 || k >= BUILD.kinds.length) return;
    if (b.lv[k] >= BUILD.maxLevel) { note(p, BUILD.kinds[k] + ' already max level hai.'); return; }
    const cost = BUILD.cost(b.lv[k]);
    if (!canAfford(p, cost)) { note(p, 'Upgrade ke liye ' + costList(cost) + ' chahiye.'); return; }
    spend(p, cost);
    b.lv[k]++;

  } else if (d.type === 'train') {
    const T = Object.prototype.hasOwnProperty.call(TYPES, d.unitType) ? TYPES[d.unitType] : null;
    if (!T || !T.res || !p.alive) return;
    if (!canAfford(p, T.res)) { note(p, (T.label || d.unitType) + ' ke liye ' + costList(T.res) + ' chahiye.'); return; }
    const at = T.at || 'home';
    const requestedBaseId = Number(d.baseId);
    const productionBase = bases[requestedBaseId] || (at === 'home' ? bases[p.baseId] : null);

    if (!productionBase || productionBase.owner !== p.id || !canProduceAt(productionBase.type, at)) {
      note(p, at === 'air' ? 'Jet sirf Air Base se banta hai. Pehle APC se Air Base capture karo.' :
             at === 'heli' ? 'Helicopter sirf Heli Base se banta hai. Pehle APC se Heli Base capture karo.' : 'Is unit ke liye tumhara production base nahi mila.');
      return;
    }

    if (p.queue.filter((x) => x.baseId === productionBase.id).length >= BASE.maxQueue) return;
    if (!canAllocateUnitGroup(p.id, d.unitType)) return;
    if (militaryUsed(p) + (T.mil || 0) > MIL_CAP) { note(p, 'Military limit full (' + MIL_CAP + ').'); return; }

    spend(p, T.res);
    p.queue.push({ type: d.unitType, left: T.time, at, baseId: productionBase.id });
  }
}

wss.on('connection', (ws, req) => {
  const ip = security.clientIp(req); // spoof-resistant (rightmost trusted X-Forwarded-For entry)
  // ws throws on an unhandled 'error' event (e.g. a frame over maxPayload) which would crash the whole server - always listen.
  ws.on('error', (e) => { if (e && String(e.code).startsWith('WS_ERR_')) security.strike(ip, 'ws-protocol'); });
  if ((connPerIp.get(ip) || 0) >= MAX_CONN_PER_IP) return ws.close(1013, 'too many connections');
  connPerIp.set(ip, (connPerIp.get(ip) || 0) + 1);
  ws.isAlive = true;
  ws.on('pong', () => { ws.isAlive = true; });
  ws.on('close', () => { const n = (connPerIp.get(ip) || 1) - 1; if (n <= 0) connPerIp.delete(ip); else connPerIp.set(ip, n); });
  const p = createPlayer(ws);
  if (!p) { ws.send(JSON.stringify({ type: 'full' })); return ws.close(); }
  const id = p.id, slot = p.slot, base = bases[p.baseId];

  ws.send(JSON.stringify({
    type: 'hello', id, tile: TILE, stride: STRIDE, size: N, mini: miniB64, miniK: MINI_K, chunk: CS, spawn: { x: base.x, y: base.y },
    fields: FIELDS, types: TYPES, baseHp: BASE.hp, baseDefenseHp: BASE.defenseHp,
    baseVision: BASE.vision, fog: FOG.on, mapType: MAP_TYPE, rivers: riverBands, riverC: riverCenters, riverHalf: RIVER_HALF,
    jetStates: JS_NAMES, mapId: MAP_ID, milCap: MIL_CAP, accelCfg: ACCEL,
    stealthCfg: STEALTH,
    buildCfg: { kinds: BUILD.kinds, maxLevel: BUILD.maxLevel, costs: Array.from({ length: BUILD.maxLevel }, (_, i) => BUILD.cost(i)) },
    resKeys: RES_KEYS,
    jetCfg: { runway: JET.runway, hold: JET.hold, holdRadius: JET.holdRadius, passLimit: JET.passLimit },
    missileCfg: MISSILE_CFG,
    tankCfg: { ...TANK_CFG, types: [...TANK_FX_TYPES], shellSpeed: SHELL.speed },
    [PROTO.fallen]: packFalls(p, base)
  }));

  ws.on('message', (msg, isBinary) => {
    if (isBinary) return; // protocol is JSON text only
    const now = Date.now();
    p.rl = Math.min(CMD_RATE.cap, (p.rl == null ? CMD_RATE.cap : p.rl) + (now - (p.rlT || now)) / 1000 * CMD_RATE.perSec); p.rlT = now;
    if (p.rl < 1) { if (++p.rlDrops > CMD_RATE.kickAfterDrops) { security.strike(ip, 'cmd-flood'); ws.terminate(); } return; } // flood: command drop, bahut zyada ho to disconnect
    if (p.rl > CMD_RATE.cap - 1) p.rlDrops = 0;
    p.rl -= 1;
    try { handleCommand(p, JSON.parse(msg)); } catch (e) { if (process.env.DEBUG_ERRORS) console.log('SWALLOWED:', e.stack); }
  });

  ws.on('close', () => {
    killPlayer(p);
    spawnSlots[slot].used = false;
    delete players[id];
  });
});

// ================= PATHFINDING =================
const G = new Float32Array(STRIDE * STRIDE), PAR = new Int32Array(STRIDE * STRIDE);
const SEEN = new Uint32Array(STRIDE * STRIDE), CLOSED = new Uint32Array(STRIDE * STRIDE);
const HF = new Float32Array(700000), HN = new Int32Array(700000);
let stampId = 0, hs = 0;

function hpush(f, n) {
  let i = hs++;
  while (i > 0) {
    const p = (i - 1) >> 1;
    if (HF[p] <= f) break;
    HF[i] = HF[p];
    HN[i] = HN[p];
    i = p;
  }
  HF[i] = f;
  HN[i] = n;
}

function hpop() {
  const top = HN[0];
  hs--;
  if (hs > 0) {
    const f = HF[hs], n = HN[hs];
    let i = 0;
    for (;;) {
      let c = 2 * i + 1;
      if (c >= hs) break;
      if (c + 1 < hs && HF[c + 1] < HF[c]) c++;
      if (HF[c] >= f) break;
      HF[i] = HF[c];
      HN[i] = HN[c];
      i = c;
    }
    HF[i] = f;
    HN[i] = n;
  }
  return top;
}

function nearestFree(c, r) {
  for (let rad = 0; rad <= 10; rad++)
    for (let dy = -rad; dy <= rad; dy++)
      for (let dx = -rad; dx <= rad; dx++)
        if (Math.max(Math.abs(dx), Math.abs(dy)) === rad && tileOK(c + dx, r + dy)) return [c + dx, r + dy];
  return null;
}

function lineClear(x0, y0, x1, y1, r) {
  const n = Math.ceil(Math.hypot(x1 - x0, y1 - y0) / 16);
  for (let i = 1; i <= n; i++) {
    const t = i / n;
    if (!freeAt(x0 + (x1 - x0) * t, y0 + (y1 - y0) * t, r)) return false;
  }
  return true;
}

const DX8 = [1, -1, 0, 0, 1, 1, -1, -1];
const DY8 = [0, 0, 1, -1, 1, -1, 1, -1];

function findPath(sx, sy, ex, ey) {
  const s = nearestFree(Math.floor(sx / TILE), Math.floor(sy / TILE));
  const e = nearestFree(Math.floor(ex / TILE), Math.floor(ey / TILE));
  if (!s || !e) return null;

  const si = STRIDE * s[1] + s[0], ei = STRIDE * e[1] + e[0];
  const h = (c, r) => {
    const dx = Math.abs(c - e[0]), dy = Math.abs(r - e[1]);
    return (dx + dy - 0.586 * Math.min(dx, dy)) * 1.5;
  };

  stampId++;
  hs = 0;
  G[si] = 0;
  SEEN[si] = stampId;
  PAR[si] = -1;
  hpush(h(s[0], s[1]), si);

  let best = si, bestH = h(s[0], s[1]), exp = 0;
  while (hs > 0 && exp < 60000) {
    const cur = hpop();
    if (CLOSED[cur] === stampId) continue;
    CLOSED[cur] = stampId;
    exp++;
    if (cur === ei) { best = cur; break; }

    const cr = Math.floor(cur / STRIDE), cc = cur - cr * STRIDE, ch = h(cc, cr);
    if (ch < bestH) { bestH = ch; best = cur; }

    for (let k = 0; k < 8; k++) {
      const nc = cc + DX8[k], nr = cr + DY8[k], sc = stepCost(nc, nr);
      if (!sc) continue;

      // Corrected diagonal movement check:
      if (k > 3 && (!stepCost(cc + DX8[k], cr) || !stepCost(cc, cr + DY8[k]))) continue;

      const ni = STRIDE * nr + nc, ng = G[cur] + (k > 3 ? 1.414 : 1) * sc;
      if (SEEN[ni] === stampId && ng >= G[ni]) continue;
      SEEN[ni] = stampId;
      G[ni] = ng;
      PAR[ni] = cur;
      if (hs < HF.length) hpush(ng + h(nc, nr), ni);
    }
  }

  const cells = [];
  for (let i = best; i !== -1; i = PAR[i]) {
    const r = Math.floor(i / STRIDE);
    cells.push({ x: (i - r * STRIDE + 0.5) * TILE, y: (r + 0.5) * TILE });
  }
  cells.reverse();

  const out = [];
  let a = 0;
  while (a < cells.length - 1) {
    let b = Math.min(cells.length - 1, a + 40);
    while (b > a + 1 && !lineClear(cells[a].x, cells[a].y, cells[b].x, cells[b].y, 16)) b--;
    out.push(cells[b]);
    a = b;
  }

  return out.length ? out : [cells[0]];
}

const pathQ = [], pathCache = new Map();
const resetNav = (u) => { u.path = null; u.pg = null; u.pend = false; };

function pathWork() {
  const t0 = process.hrtime.bigint();
  while (pathQ.length && Number(process.hrtime.bigint() - t0) < 6e6) {
    const r = pathQ.shift(), u = r.u;
    if (units[u.id] !== u || !u.pend || u.gx !== r.x || u.gy !== r.y) continue;

    const key = Math.floor(u.x / 160) + ',' + Math.floor(u.y / 160) + '>' + Math.floor(r.x / 80) + ',' + Math.floor(r.y / 80);
    let c = pathCache.get(key);

    if (!(c && c.p && c.t > tick - 60 && lineClear(u.x, u.y, c.p[0].x, c.p[0].y, 16))) {
      c = { p: findPath(u.x, u.y, r.x, r.y), t: tick };
      pathCache.set(key, c);
    }

    u.pend = false;
    u.pg = { x: r.x, y: r.y };
    if (c.p) { u.path = c.p; u.pi = 0; }
    else u.pt = tick + 40;
  }

  if (pathCache.size > 300) pathCache.clear();
}

function navigate(u, tx, ty) {
  if (u.pg && Math.hypot(u.pg.x - tx, u.pg.y - ty) > 80) resetNav(u);

  if (!u.path) {
    const d = Math.hypot(tx - u.x, ty - u.y);
    if (d < 60 || (d < 1500 && lineClear(u.x, u.y, tx, ty, 16))) return { x: tx, y: ty, final: true };
    if (u.pend) return { x: u.x, y: u.y, final: true };

    if (tick - u.pt >= 20) {
      u.pend = true;
      u.pt = tick;
      u.gx = tx;
      u.gy = ty;
      pathQ.push({ u, x: tx, y: ty });
      return { x: u.x, y: u.y, final: true };
    }

    return { x: tx, y: ty, final: true };
  }

  const wpR = TYPES[u.type].wpRadius || 28; // wheeled gaadi ka turning circle bada hai => waypoint thoda door se bhi 'reached'
  while (u.pi < u.path.length - 1 && Math.hypot(u.path[u.pi].x - u.x, u.path[u.pi].y - u.y) < wpR) u.pi++;
  if (u.pi >= u.path.length - 1) return { x: tx, y: ty, final: true };
  return { x: u.path[u.pi].x, y: u.path[u.pi].y, final: false };
}

function buildHash(list) {
  const h = new Map();
  for (const u of list) {
    const k = cellKey(u.x, u.y);
    if (!h.has(k)) h.set(k, []);
    h.get(k).push(u);
  }
  return h;
}

// ================= GAME LOOP =================
function forwardNowFor(u) { return u.vx * Math.cos(u.a) + u.vy * Math.sin(u.a); }

// Lead aim: target ki velocity ke hisaab se aage ka point (AA tank). T.lead na ho to seedha target par.
function leadAngle(T, u, t) {
  const dx = t.x - u.x, dy = t.y - u.y;
  if (!T.lead || !T.shellSpeed) return Math.atan2(dy, dx);
  const vx = t.vx || 0, vy = t.vy || 0, S = T.shellSpeed;
  const a = vx * vx + vy * vy - S * S, b = 2 * (dx * vx + dy * vy), c = dx * dx + dy * dy;
  let tt = 0;
  if (Math.abs(a) < 1e-6) tt = b !== 0 ? -c / b : 0;
  else {
    const disc = b * b - 4 * a * c;
    if (disc >= 0) {
      const sq = Math.sqrt(disc), r = [(-b - sq) / (2 * a), (-b + sq) / (2 * a)].filter((x) => x > 0);
      tt = r.length ? Math.min(...r) : 0;
    }
  }
  tt = clamp(tt, 0, 1.2);
  return Math.atan2(dy + vy * tt, dx + vx * tt);
}

// ---- S-400 SAM: launcher elevation (u.el 0..1) + missile queue ----
// fireSam() har tick 'samReq' lagata hai jab target range mein ho. Gaadi khadi ho + request ho => launcher uthta hai (raiseSec). el==1 par hi missile nikalte hain.
// Request band (ya move order) => lowerDelay ke baad launcher wapas lett jaata hai (lowerSec). Launcher uthne ke dauran gaadi hil nahi sakti (ai() dv=0 karta hai).
function samLaunchOne(u, T, tg) {
  if (missiles.length >= MG.maxActive) return;
  const t = tg.k === 'b' ? bases[tg.id] : units[tg.id];
  if (!t || t.owner === u.owner || t.hp <= 0) { u.sq = 0; return; }
  const side = (u.sn = (u.sn || 0) + 1) & 1 ? 1 : -1, c = Math.cos(u.a), s = Math.sin(u.a);
  const mx = u.x + c * T.muzzleFwd - s * side * 4, my = u.y + s * T.muzzleFwd + c * side * 4;
  const a = Math.atan2(t.y - my, t.x - mx);
  missiles.push({ id: ++missileSeq, x: mx, y: my, a, sp: T.samSpeed0, spMax: T.samSpeedMax, acc: T.samAccel, turn: T.samTurn, z: T.samZ, owner: u.owner, unitId: u.id, tk: 'u', tid: t.id, life: T.samLife, age: 0, mul: T.samMul, airOnly: true });
  u.reveal = u.reveal || {}; u.reveal[t.owner] = tick + 150;
  t.reveal = t.reveal || {}; t.reveal[u.owner] = tick + 150;
  u.lastShot = tick;
  ev('mf', Math.round(mx), Math.round(my), Math.round(T.samZ * 10), Math.round(a * 100));
}
function samStep(u, T) {
  if (u.el == null) { u.el = 0; u.sq = 0; u.sqt = 0; }
  if (u.move) u.samReq = -99999;                                   // move order => launcher pehle neeche
  const idle = (tick - (u.samReq || -99999)) * DT, want = idle < 0.4;
  const still = Math.hypot(u.vx || 0, u.vy || 0) < T.samStill;
  if (want && still) u.el = Math.min(1, u.el + DT / T.raiseSec);
  else if (idle > T.lowerDelay || !still || u.move) u.el = Math.max(0, u.el - DT / T.lowerSec);
  if (u.el < 0.999) { if (u.sq > 0 && u.el < 0.9) u.sq = 0; return; }  // launcher poora khada nahi => salvo ruk/cancel
  if (u.sq > 0) {
    u.sqt -= DT;
    if (u.sqt <= 0) { samLaunchOne(u, T, u.rtg); u.sq--; u.sqt = T.salvoGap; }
  }
}
const elOf = (u) => (TYPES[u.type].sam ? Math.round((u.el || 0) * 100) / 100 : 0);

function ai(u, hash) {
  const T = TYPES[u.type];
  let dvx = 0, dvy = 0, aim = null, turretAim = null;

  const go = (tx, ty, slow) => {
    const dx = tx - u.x, dy = ty - u.y, d = Math.hypot(dx, dy);
    if (d > 1) {
      const s = T.speed * (u.speedMul || 1) * Math.min(1, d / (slow > 1 && T.stopDist ? Math.max(slow, T.stopDist) : slow)); // wheeled: brake distance ke hisaab se pehle se dheemi
      dvx = dx / d * s;
      dvy = dy / d * s;
    }
    return d;
  };

  const nav = (tx, ty) => T.fly ? { x: tx, y: ty, final: true } : navigate(u, tx, ty);
  u.cd -= DT;
  if (T.sam) samStep(u, T);
  if (T.rocket && (u.rq || 0) > 0) { // salvo: ek-ek rocket, turret ki current direction mein (lead point par ghoomta hai)
    u.rqt -= DT;
    if (u.rqt <= 0) {
      const tg = u.rtg, t = tg && (tg.k === 'b' ? bases[tg.id] : units[tg.id]);
      if (!t || t.owner === u.owner) u.rq = 0;
      else {
        const wh = Number.isFinite(u.ta) ? u.ta : u.a, side = u.rn & 1 ? 1 : -1, ca0 = Math.cos(wh), sa0 = Math.sin(wh);
        const h = wh + (Math.random() - 0.5) * 2 * (T.spread || 0), c = Math.cos(h), s = Math.sin(h);
        const mx = u.x + ca0 * T.muzzle - sa0 * side * 9, my = u.y + sa0 * T.muzzle + ca0 * side * 9;
        shells.push({
          x: mx, y: my, ox: mx, oy: my, vx: c * T.shellSpeed, vy: s * T.shellSpeed,
          life: (T.range * 1.35) / T.shellSpeed, owner: u.owner, unitId: u.id, dmg: T.dmg, mode: 0, fx: 3, ty: u.type, nk: 1,
          sp: T.shellSpeed, d0: Math.max(1, Math.hypot(t.x - mx, t.y - my)), tl: (TYPES[t.type] && TYPES[t.type].visualLift) || (TYPES[t.type] && TYPES[t.type].fly ? 50 : 18)
        });
        ev('f', Math.round(u.x), Math.round(u.y), u.type, Math.round(wh * 100), u.id, u.rn);
        u.lastShot = tick; u.rn++; u.rq--; u.rqt = T.rocketGap || 0.1;
      }
    }
  }
  if (T.burst) { // AA tank: reload timer chalta hai; kuch der fire na ho to burst counter reset
    if ((u.rl || 0) > 0) u.rl = Math.max(0, u.rl - DT);
    else if ((u.bt || 0) > 0 && (tick - (u.lastShot || 0)) * DT > 1.5) u.bt = 0;
  }

  // goli chalao: barrel target par aaye (fireTol) aur reload (u.cd) khatam ho tabhi. Tank reload = TYPES.tank.cd (4 sec).
  // AA tank: do barrel baari-baari se, burstSeconds tak lagatar, phir reloadSeconds reload. Goli turret ki direction mein jaati hai (turret lead point par ghoomta hai).
  const fireBurst = (t, aimAng) => {
    const wh = Number.isFinite(u.ta) ? u.ta : u.a;
    if (u.cd > 0 || (u.rl || 0) > 0 || Math.abs(angDiff(aimAng, wh)) >= (T.fireTol || 0.05)) return;
    u.side = (u.side || 0) ^ 1;
    const sd = u.side ? 1 : -1, ca = Math.cos(wh), sa = Math.sin(wh);
    const h = wh + (Math.random() - 0.5) * 2 * (T.spread || 0), c = Math.cos(h), s = Math.sin(h);
    const mx = u.x + ca * T.muzzle - sa * sd * (T.barrelSep || 10), my = u.y + sa * T.muzzle + ca * sd * (T.barrelSep || 10);
    shells.push({
      x: mx, y: my, ox: mx, oy: my, vx: c * T.shellSpeed, vy: s * T.shellSpeed,
      life: (T.range * 1.3) / T.shellSpeed, owner: u.owner, unitId: u.id, dmg: T.dmg, mode: 'a', fx: 2, ty: u.type, nk: 1,
      sp: T.shellSpeed, d0: Math.max(1, Math.hypot(t.x - mx, t.y - my)), tl: TYPES[t.type].visualLift || 50 // client tracer: muzzle se target ki unchai tak uthta hai
    });
    u.reveal = u.reveal || {}; u.reveal[t.owner] = tick + 150;
    t.reveal = t.reveal || {}; t.reveal[u.owner] = tick + 150;
    u.cd = T.cd + clamp(u.cd, -DT, 0);
    u.lastShot = tick;
    u.bt = (u.bt || 0) + T.cd;
    if (u.bt >= T.burst) { u.bt = 0; u.rl = T.reload; }
    ev('f', Math.round(u.x), Math.round(u.y), u.type, Math.round(wh * 100), u.id, u.side);
  };
  // Rocket Launcher: volley shuru (turret target par aligned + reload khatam), rockets neeche salvo queue se rocketGap par nikalte hain
  const fireRocketVolley = (t, aimAng) => {
    const wh = Number.isFinite(u.ta) ? u.ta : u.a;
    if (u.cd > 0 || (u.rq || 0) > 0 || Math.abs(angDiff(aimAng, wh)) >= (T.fireTol || 0.06)) return;
    u.rq = T.salvo || 6; u.rqt = 0; u.rn = 0; u.rtg = { k: units[t.id] === t ? 'u' : 'b', id: t.id };
    u.cd = T.cd;
    u.reveal = u.reveal || {}; u.reveal[t.owner] = tick + 200;
    t.reveal = t.reveal || {}; t.reveal[u.owner] = tick + 200;
  };
  // S-400: target range mein => launcher uthao (samReq). Poora uth jaye + reload khatam => salvo queue (samStep missile nikalta hai). Aim angle ki zarurat nahi (vertical launch).
  const fireSam = (t) => {
    u.samReq = tick;
    if (u.el < 0.999 || u.cd > 0 || (u.sq || 0) > 0) return;
    u.sq = T.salvo || 2; u.sqt = 0; u.rtg = { k: units[t.id] === t ? 'u' : 'b', id: t.id };
    u.cd = T.cd;
  };
  const fireAt = (t, aimAng) => {
    if (T.sam) return fireSam(t);
    if (T.rocket) return fireRocketVolley(t, aimAng);
    if (T.burst) return fireBurst(t, aimAng);
    const weaponHeading = T.turret ? (Number.isFinite(u.ta) ? u.ta : u.a) : u.a;
    if (u.cd > 0 || Math.abs(angDiff(aimAng, weaponHeading)) >= (T.fireTol || 0.15)) return;
    const shotHeading = T.turret ? u.ta : aimAng;
    const c = Math.cos(shotHeading), s = Math.sin(shotHeading);
    shells.push({
      x: u.x + c * (T.muzzle || (T.r + 4)), y: u.y + s * (T.muzzle || (T.r + 4)),
      vx: c * SHELL.speed, vy: s * SHELL.speed,
      life: SHELL.life, owner: u.owner, unitId: u.id, dmg: T.dmg,
      mode: T.aa ? 'a' : (T.fly ? 0 : 'g'), // 'a' = sirf air units ko lagti hai (AA tank) | 'g' = sirf ground (normal tank) | 0 = sab (heli)
      fx: TANK_FX_TYPES.has(u.type) ? 1 : 0, ty: u.type // fx=1 => client shell sprite + hit effect dikhata hai
    });
    u.reveal = u.reveal || {};
    u.reveal[t.owner] = tick + 150;
    t.reveal = t.reveal || {};
    t.reveal[u.owner] = tick + 150;
    u.cd = T.cd;
    ev('f', Math.round(u.x), Math.round(u.y), u.type, Math.round(shotHeading * 100), u.id); // [4] = goli ki heading*100, [5] = shooter id (muzzle flash ke liye)
  };
  // sabse paas ka dushman jo ye unit hit kar sakta hai (AA tank sirf air, normal tank sirf ground/base)
  const findEnemy = () => {
    const acq = Math.max(T.range * 1.2, T.vision || 0); // vision area mein koi bhi enemy aaye to auto-engage
    let best = null, bd = acq;
    near(hash, u.x, u.y, Math.ceil(acq / 100), (o) => {
      if (o.owner === u.owner) return;
      if (stealthHidden(o, u.owner) || !canHitUnit(T, o)) return;
      const ddx = o.x - u.x, ddy = o.y - u.y, d = Math.sqrt(ddx * ddx + ddy * ddy); // Math.hypot slow hai
      if (d < bd) { bd = d; best = { k: 'u', id: o.id }; }
    });
    if (canHitBase(T)) for (const id in bases) {
      const b = bases[id];
      if (b.owner === u.owner || b.owner === 0) continue;
      const d = Math.hypot(b.x - u.x, b.y - u.y) - b.r;
      if (d < bd) { bd = d; best = { k: 'b', id: b.id }; }
    }
    return best;
  };

  if (T.capture && u.captureTarget) {
    const b = bases[u.captureTarget];

    if (!b || b.owner === u.owner) {
      u.captureTarget = null;
      u.captureProgress = 0;
      u.move = false;
      u.path = null;
    } else {
      // APC base ke mooh (entrance) tak jaata hai; wahan pahunchte hi capture shuru.
      const mouth = BASE_MOUTH[b.type] || BASE_MOUTH.home;
      const gx = b.x + mouth.x, gy = b.y + mouth.y;
      const d = Math.hypot(u.x - gx, u.y - gy);

      if (d > MOUTH_REACH) {
        const w = nav(gx, gy);
        go(w.x, w.y, w.final ? 40 : 1);
      } else {
        u.move = false;
        u.path = null;
        u.vx = 0;
        u.vy = 0;

        const reason = captureBlockReason(u, b);
        if (!reason) {
          u.captureProgress = Math.min(CAPTURE_RULES.time, (u.captureProgress || 0) + DT);
        } else {
          u.captureProgress = Math.max(0, (u.captureProgress || 0) - DT * 2);
          if (tick >= (u.captureNoticeAt || 0)) {
            note(players[u.owner], reason);
            u.captureNoticeAt = tick + CAPTURE_RULES.noticeCooldownTicks;
          }
        }
        if (u.captureProgress >= CAPTURE_RULES.time) captureBase(u, b);
      }
    }

  } else if (T.captureOnly) {
    if (u.move) {
      const w = nav(u.tx, u.ty);
      go(w.x, w.y, w.final ? 80 : 1);
      if (Math.hypot(u.tx - u.x, u.ty - u.y) < 10) {
        u.move = false;
        u.path = null;
      }
    }

  } else if (u.fslot) {
    // FORMATION FOLLOWER: apne slot par rehta hai (leader ke saath), aur leader jis target par fire kar raha hai usi par fire karta hai
    const L = units[u.fl];
    const w = nav(u.fslot.x, u.fslot.y);
    if (T.fly || Math.hypot(u.fslot.x - u.x, u.fslot.y - u.y) > 10) go(w.x, w.y, w.final ? 50 : 1);

    const tg = L && L.target;
    const t = tg ? (tg.k === 'b' ? bases[tg.id] : units[tg.id]) : null;
    if (t && t.owner !== u.owner && (tg.k === 'b' ? canHitBase(T) : (!stealthHidden(t, u.owner) && canHitUnit(T, t)))) {
      const dx = t.x - u.x, dy = t.y - u.y, d = Math.hypot(dx, dy) - (t.r || TYPES[t.type].r);
      turretAim = leadAngle(T, u, t);
      if (d <= T.range) { aim = turretAim; fireAt(t, aim); }
    } else if (L && !L.target && !L.move && (tick + u.id) % 8 === 0) {
      // follower ne dushman dekha => poora group (leader) us taraf mudta hai
      const best = findEnemy();
      if (best) { L.target = best; L.auto = true; resetNav(L); }
    }

  } else if (u.target) {
    const t = u.target.k === 'b' ? bases[u.target.id] : units[u.target.id];

    if (!t || t.owner === u.owner || (u.target.k === 'u' && (stealthHidden(t, u.owner) || !canHitUnit(T, t))) || (u.target.k === 'b' && !canHitBase(T))) { u.target = null; u.auto = false; }
    else {
      const dx = t.x - u.x, dy = t.y - u.y, d = Math.hypot(dx, dy) - (t.r || TYPES[t.type].r);
      turretAim = leadAngle(T, u, t);

      if (u.auto && d > Math.max(T.range * 1.5, (T.vision || 0) * 1.15)) {
        u.target = null;
        turretAim = null;
        u.auto = false;
      } else {
        if (d <= T.range) { aim = turretAim; fireAt(t, aim); }
        // pehle target ki taraf badho, phir fire: formation group ka leader itna paas jaata hai ki poora group range mein aa jaye
        const appr = u.fext ? Math.max(T.range * 0.5, T.range - u.fext) : T.range;
        if (d > appr) {
          const w = nav(t.x, t.y);
          go(w.x, w.y, 1);
        }
      }
    }

  } else if (u.move) {
    const w = nav(u.tx, u.ty);
    go(w.x, w.y, w.final ? 80 : 1);
    if (Math.hypot(u.tx - u.x, u.ty - u.y) < 10) {
      u.move = false;
      u.path = null;
    }

  } else if ((tick + u.id) % 8 === 0) {
    const best = findEnemy();
    if (best) { u.target = best; u.auto = true; }
  }

  if (T.sam && (u.el || 0) > 0.02) { dvx = 0; dvy = 0; } // launcher khada hai: pehle neeche, phir chalna
  if (u.fHold && !T.fly) { dvx = 0; dvy = 0; } // group abhi jagah par ghoom raha hai: sab ghoomne ke baad hi chalenge
  if (T.fly && u.z < HELI_FLIGHT_ALTITUDE) {
    dvx = 0;
    dvy = 0;
    u.vx = 0;
    u.vy = 0;
  }

  u.dvx = dvx;
  u.dvy = dvy;
  const desiredSpeed = Math.hypot(dvx, dvy);

  if (T.wheeled && !T.fly) { // APC: 6 tyre wali vehicle physics (wheeledDrive)
    wheeledDrive(u, T, dvx, dvy);
    u.ta = u.a;
    u.dvx = u.vx;
    u.dvy = u.vy;
    return;
  }

  if (!T.fly) {
    const hasMoveVector = desiredSpeed > 1;
    const desiredHeading = hasMoveVector ? Math.atan2(dvy, dvx) : ((!T.turret && aim !== null) ? aim : (Number.isFinite(u.fhead) ? u.fhead : u.a));
    const fwdPrev = u.vx * Math.cos(u.a) + u.vy * Math.sin(u.a);
    const speedFraction = clamp(Math.abs(fwdPrev) / Math.max(1, T.speed), 0, 1);
    const steeringRate = T.turn * (1 - 0.38 * speedFraction);
    const initialError = angDiff(desiredHeading, u.a);
    const steer = clamp(initialError, -steeringRate * DT, steeringRate * DT);

    u.a += steer;

    // Collision / hit se mila spin (rad/s): body ghoomti hai aur khud decay hota hai.
    if (u.yaw) {
      u.a += u.yaw * DT;
      u.yaw *= Math.exp(-PHYS.yawDamp * DT);
      if (Math.abs(u.yaw) < 0.03) u.yaw = 0;
    }

    const remainingError = angDiff(desiredHeading, u.a);
    const alignment = hasMoveVector ? Math.max(0, Math.cos(remainingError)) : 0;
    // turnFirst: pehle jagah par ghoomo, seedha hone ke baad hi chalo.
    // Khade/dheemi gaadi: error > turnFirst ho to ruk ke ghoomegi. Chalti gaadi: sirf bade mod (> 0.5 rad ~29 deg) par ruk ke ghoomegi.
    // turnLock hysteresis hai — path ke chhote corrections par baar-baar rukna nahi hoga.
    let mustTurnFirst = false;
    if (T.turnFirst) {
      const err = Math.abs(remainingError);
      if (!hasMoveVector || err < T.turnFirst) u.turnLock = false;
      else if (err > 0.5 || Math.abs(forwardNowFor(u)) < 25) u.turnLock = true;
      mustTurnFirst = !!u.turnLock;
    }

    // --- Velocity ko NAYI heading ke axes mein todo: forward (engine/brake) + lateral (tyre grip) ---
    const fx = Math.cos(u.a), fy = Math.sin(u.a), rx = -fy, ry = fx;
    const forwardNow = u.vx * fx + u.vy * fy;
    let lateralNow = u.vx * rx + u.vy * ry;

    const targetForward = mustTurnFirst ? 0 : desiredSpeed * alignment;
    const delta = targetForward - forwardNow;
    const driveRate = Math.abs(targetForward) < Math.abs(forwardNow) ? (T.brake || T.accel * 1.6) : T.accel;
    const forwardNext = forwardNow + clamp(delta, -driveRate * DT, driveRate * DT);

    // Lateral friction: heading ghoomi par velocity wahin rehti hai => sideways component banta hai, grip use dheere khatam karta hai.
    const steerLoad = clamp(Math.abs(steer) / Math.max(1e-6, T.turn * DT), 0, 1) * speedFraction;
    const grip = (T.grip || 7) * PHYS.gripScale * (1 - PHYS.driftLoss * steerLoad);
    lateralNow *= Math.exp(-grip * DT);
    if (Math.abs(lateralNow) < PHYS.stickSpeed) lateralNow = 0;

    u.vx = fx * forwardNext + rx * lateralNow;
    u.vy = fy * forwardNext + ry * lateralNow;

    const vmax = T.speed * PHYS.maxSpeedMul, vlen = Math.hypot(u.vx, u.vy);
    if (vlen > vmax) { u.vx *= vmax / vlen; u.vy *= vmax / vlen; }
    if (!hasMoveVector && vlen < PHYS.parkSpeed) { u.vx = 0; u.vy = 0; } // parking brake

    if (T.turret) {
      if (!Number.isFinite(u.ta)) u.ta = u.a;
      if (turretAim !== null) {
        // target hai: turret seedha target ki taraf (hull nahi ghoomta)
        u.tIdle = 0;
        u.ta += clamp(angDiff(turretAim, u.ta), -T.turretTurn * DT, T.turretTurn * DT);
      } else {
        // target nahi: turret pehle last direction par ruka rehta hai (hull ghoome tab bhi world mein wahin), phir dheere dheere aage wapas
        u.tIdle = (u.tIdle || 0) + DT;
        if (u.tIdle >= (T.turretReturnDelay || 0)) {
          const rate = T.turretReturnTurn || T.turretTurn;
          u.ta += clamp(angDiff(u.a, u.ta), -rate * DT, rate * DT);
        }
      }
    } else {
      u.ta = u.a;
    }

  } else {
    let ax = dvx - u.vx, ay = dvy - u.vy;
    const am = Math.hypot(ax, ay), currentSpeed = Math.hypot(u.vx, u.vy);
    const rate = desiredSpeed + 2 < currentSpeed ? (T.brake || T.accel * 1.5) : T.accel;
    const maxDelta = rate * DT;

    if (am > maxDelta && am > 0) {
      ax *= maxDelta / am;
      ay *= maxDelta / am;
    }

    u.vx += ax;
    u.vy += ay;

    const movingHeading = Math.hypot(u.vx, u.vy) > 15 ? Math.atan2(u.vy, u.vx) : null;
    if (movingHeading !== null) u.a += clamp(angDiff(movingHeading, u.a), -T.turn * DT, T.turn * DT);
    else if (aim !== null) u.a += clamp(angDiff(aim, u.a), -T.turn * DT, T.turn * DT);            // khade heli ka muh target ki taraf
    else if (Number.isFinite(u.fhead)) u.a += clamp(angDiff(u.fhead, u.a), -T.turn * DT, T.turn * DT); // formation mein khade heli ka muh group ki direction mein
    u.ta = u.a;
  }

  u.dvx = u.vx;
  u.dvy = u.vy;
}

// ---- Collision broad-phase (fast) ----
// Pehle: har unit ke liye near() (3x3 cells of 100px, closure ke saath) => bhide hue army mein O(n^2).
// Ab: ground aur air ke liye alag grid, cell 64px (max r1+r2 = 52 < 64), linked-list typed arrays, sirf 3x3 paas ke cells.
// Physics (collidePair) bilkul wahi hai jo pehle thi; jets collide nahi karte.
const CG = 64, CGN = Math.ceil(MAPPX / CG) + 3;
const cgHead = [new Int32Array(CGN * CGN).fill(-1), new Int32Array(CGN * CGN).fill(-1)];
let cgNext = new Int32Array(2048), cgCell = new Int32Array(2048), cgArr = [];
function collideAll(list) {
  cgArr.length = 0;
  for (const u of list) if (!TYPES[u.type].jet && !u.exitPath) cgArr.push(u);
  const n = cgArr.length;
  if (cgNext.length < n) { cgNext = new Int32Array(n * 2); cgCell = new Int32Array(n * 2); }
  const used = [[], []];
  for (let i = 0; i < n; i++) {
    const u = cgArr[i], g = TYPES[u.type].fly ? 1 : 0;
    const cx = Math.max(0, Math.min(CGN - 3, (u.x / CG) | 0)) + 1, cy = Math.max(0, Math.min(CGN - 3, (u.y / CG) | 0)) + 1;
    const cell = cx * CGN + cy, head = cgHead[g];
    cgCell[i] = cell;
    if (head[cell] < 0) used[g].push(cell);
    cgNext[i] = head[cell]; head[cell] = i;
  }
  for (let i = 0; i < n; i++) {
    const u = cgArr[i], Tu = TYPES[u.type], head = cgHead[Tu.fly ? 1 : 0], cell = cgCell[i];
    for (let dx = -1; dx <= 1; dx++) for (let dy = -1; dy <= 1; dy++) {
      for (let j = head[cell + dx * CGN + dy]; j >= 0; j = cgNext[j]) {
        const o = cgArr[j];
        if (o.id <= u.id) continue;
        collidePair(u, o, Tu, TYPES[o.type]);
      }
    }
  }
  for (let g = 0; g < 2; g++) for (const c of used[g]) cgHead[g][c] = -1;
}

function collidePair(u, o, Tu, To) {
  const dx = o.x - u.x, dy = o.y - u.y, md = Tu.r + To.r;
  if (dx * dx + dy * dy >= md * md) return;

  const air = !!Tu.fly;
  let d = Math.sqrt(dx * dx + dy * dy), nx = 1, ny = 0;
  if (d < 0.001) d = 0.001;
  else { nx = dx / d; ny = dy / d; }

  // Soft position correction: ek tick mein sirf thoda hissa, taaki gaadiyan teleport/slide na karein.
  const ov = md - d, tm = Tu.mass + To.mass;
  const corr = air ? ov * 0.8 : clamp((ov - PHYS.slop) * PHYS.pushPct, 0, PHYS.maxPush);
  const ux = u.x - nx * corr * To.mass / tm, uy = u.y - ny * corr * To.mass / tm;
  const ox = o.x + nx * corr * Tu.mass / tm, oy = o.y + ny * corr * Tu.mass / tm;

  if (Tu.fly || freeAt(ux, uy, Tu.r)) { u.x = ux; u.y = uy; }
  if (To.fly || freeAt(ox, oy, To.r)) { o.x = ox; o.y = oy; }

  const rvx = o.vx - u.vx, rvy = o.vy - u.vy, rel = rvx * nx + rvy * ny;
  if (rel >= 0) return;
  const invSum = 1 / Tu.mass + 1 / To.mass;
  const j = -(1 + (air ? 0.1 : PHYS.restitution)) * rel / invSum;
  u.vx -= j / Tu.mass * nx;
  u.vy -= j / Tu.mass * ny;
  o.vx += j / To.mass * nx;
  o.vy += j / To.mass * ny;
  if (air) return;

  // Hull-hull friction (tangential impulse) => glancing hit par dono gaadiyan ghoomti hain.
  const tx = -ny, ty = nx, rt = rvx * tx + rvy * ty;
  const maxJt = PHYS.contactFriction * j;
  const jt = clamp(-rt / invSum, -maxJt, maxJt);
  u.vx -= jt / Tu.mass * tx;
  u.vy -= jt / Tu.mass * ty;
  o.vx += jt / To.mass * tx;
  o.vy += jt / To.mass * ty;
  u.yaw = clamp((u.yaw || 0) - PHYS.yawGain * 2 * jt / (Tu.mass * Tu.r), -PHYS.maxYaw, PHYS.maxYaw);
  o.yaw = clamp((o.yaw || 0) - PHYS.yawGain * 2 * jt / (To.mass * To.r), -PHYS.maxYaw, PHYS.maxYaw);

}

function integrate(u) {
  const r = TYPES[u.type].r, nx = u.x + u.vx * DT, ny = u.y + u.vy * DT;

  if (TYPES[u.type].fly) {
    u.x = clamp(nx, 0, MAPPX);
    u.y = clamp(ny, 0, MAPPX);
    return;
  }

  if (freeAt(nx, ny, r)) {
    u.x = nx;
    u.y = ny;
    u.stuck = 0;
  } else {
    const tree = treeInWay(nx, ny, r), k = tree ? FALL.pushKeep : -PHYS.wallBounce, fr = tree ? 1 : PHYS.wallFriction;
    if (freeAt(nx, u.y, r)) {
      u.x = nx;
      u.vy *= k;
      u.vx *= fr; // deewar ke saath ragad: tangential speed thodi kam
    } else if (freeAt(u.x, ny, r)) {
      u.y = ny;
      u.vx *= k;
      u.vy *= fr;
    } else {
      u.vx *= k;
      u.vy *= k;
      if (u.move && (u.stuck += tree ? 0.25 : 1) > 30) u.move = false;
    }
  }

  for (const id in bases) {
    const b = bases[id], dx = u.x - b.x, dy = u.y - b.y, md = b.r + r;
    if (dx * dx + dy * dy >= md * md) continue; // door wale base ke liye sqrt/hypot nahi
    const d = Math.sqrt(dx * dx + dy * dy) || 0.001;
    if (d < md) {
      const bx = dx / d, by = dy / d, px = b.x + bx * md, py = b.y + by * md;
      if (freeAt(px, py, r)) { u.x = px; u.y = py; }
      const vn = u.vx * bx + u.vy * by;
      if (vn < 0) { u.vx -= vn * bx; u.vy -= vn * by; }
    }
  }
}

function step() {
  tick++;
  pathWork();
  if (tick % Math.max(1, Math.round(BASE_SPAWN.every / DT)) === 0) spawnNeutralBase();

  for (const pid in players) {
    const p = players[pid];
    if (!p.alive) continue;
    const owned = ownedBases(p.id);
    const nowMs = Date.now();
    for (const ob of owned) {
      if (!ob.lv) continue;
      if (ob.accel && ob.accel.until <= nowMs) ob.accel = null;
      ob.lv.forEach((lvl, i) => {
        const k = BUILD.kinds[i], mul = (ob.accel && ob.accel.res === k && ob.accel.owner === p.id) ? ACCEL.mult : 1;
        p.res[k] += (ECON.baseRate + ECON.perLevel * lvl) * DT * mul;
      });
    }

    for (const q of [...p.queue]) {
      const productionBase = bases[q.baseId];
      if (!productionBase || productionBase.owner !== p.id || !canProduceAt(productionBase.type, q.at)) {
        refund(p, TYPES[q.type].res);
        p.queue.splice(p.queue.indexOf(q), 1);
      }
    }

    for (const b of owned) {
      const q = p.queue.find((item) => item.baseId === b.id);
      if (q && (q.left -= DT) <= 0) {
        if (spawnUnit(p, q.type, b.id)) p.queue.splice(p.queue.indexOf(q), 1);
        else {
          q.left = 0;
          // group slots full => ye unit kabhi spawn nahi hoga aur queue atak jati. Refund karke queue se hata do.
          if (!canAllocateUnitGroup(p.id, q.type)) {
            refund(p, TYPES[q.type].res);
            p.queue.splice(p.queue.indexOf(q), 1);
            note(p, (TYPES[q.type].label || q.type) + ' ka group slot full hai - refund ho gaya. Naye group ke liye aur base capture karo ya purane groups merge karo.');
          }
        }
      }
    }
  }

  const list = Object.values(units), hash = buildHash(list);

  updateStealth(list, hash); // cloak/detect state (jetAI aur targeting se pehle)
  updateFormations(list);    // tank/heli groups: leader, formation slots, follower targets (AI se pehle)

  // heli takeoff (jets apna altitude/takeoff jetAI mein khud sambhalte hain)
  for (const u of list) if (TYPES[u.type].fly && !TYPES[u.type].jet && u.z < HELI_FLIGHT_ALTITUDE) {
    u.z = Math.min(HELI_FLIGHT_ALTITUDE, u.z + HELI_FLIGHT_ALTITUDE * DT / HELI_TAKEOFF_SECONDS);
    if (u.z >= HELI_FLIGHT_ALTITUDE) { u.airborne = true; u.takeoff = false; }
  }

  for (const u of list) { if (u.exitPath) stepExit(u); else if (TYPES[u.type].jet) jetAI(u, hash); else ai(u, hash); }

  const liveList = Object.values(units), liveHash = buildHash(liveList);
  collideAll(liveList);
  for (const u of liveList) fellTrees(u);
  for (const u of liveList) if (!u.exitPath) integrate(u);

  if (tick % 2 === 0) animateTrees();

  for (let i = shells.length - 1; i >= 0; i--) {
    const s = shells[i];
    s.x += s.vx * DT;
    s.y += s.vy * DT;
    s.life -= DT;
    let hit = false;

    near(liveHash, s.x, s.y, 1, (o) => {
      if (hit || o.owner === s.owner) return;
      const T = TYPES[o.type];
      if (s.mode === 'a' ? !T.fly : (s.mode === 'g' ? T.fly : false)) return; // AA goli sirf air ko, normal tank ki goli sirf ground ko lagti hai

      const hx = o.x - s.x, hy = o.y - s.y, hr = T.r + SHELL.hitr;
      if (hx * hx + hy * hy < hr * hr) {
        hit = true;
        dealUnitDamage(o, s.dmg);

        const shooter = units[s.unitId];
        if (shooter) { shooter.reveal = shooter.reveal || {}; shooter.reveal[o.owner] = tick + 150; }
        o.reveal = o.reveal || {};
        o.reveal[s.owner] = tick + 150;

        const sp = Math.hypot(s.vx, s.vy);
        if (!T.jet && !s.nk) { // AA goliyon se knockback nahi; jets par bhi nahi (unka apna flight model hai)
          o.vx += s.vx / sp * SHELL.knock / T.mass;
          o.vy += s.vy / sp * SHELL.knock / T.mass;
        }
      }
    });

    if (!hit && s.mode !== 'a') for (const id in bases) { // AA goli bases ko lagti hi nahi: loop skip
      const b = bases[id];
      const bx = b.x - s.x, by = b.y - s.y, br = b.r + SHELL.hitr;
      if (b.owner !== s.owner && b.owner !== 0 && bx * bx + by * by < br * br) {
        hit = true;
        if ((b.defenseHp || 0) > 0) b.defenseHp = Math.max(0, b.defenseHp - s.dmg);
        else b.hp -= s.dmg;
      }
    }

    if (hit) { if (s.fx) ev('h', Math.round(s.x), Math.round(s.y), s.fx === 2 || s.fx === 3 ? (s.tl || 50) : 0, s.ty); else ev('h', Math.round(s.x), Math.round(s.y)); }
    if (hit || s.life <= 0) shells.splice(i, 1);
  }

  stepMissiles(liveHash); // jet missiles: guidance + hit/blast (death cleanup neeche hota hai)

  stepWrecks(); // pehle se girte wrecks: impact par blast

  for (const id in units) if (units[id].hp <= 0) {
    const u = units[id];
    if (!startCrash(u)) ev('d', Math.round(u.x), Math.round(u.y), u.type);
    delete units[id];
  }

  for (const id in bases) if (bases[id] && bases[id].hp <= 0) {
    const b = bases[id];
    ev('d', Math.round(b.x), Math.round(b.y), 'base');
    removeBase(b);
  }
}

// ---------- AIR CRASH: girta hua wreck ----------
// true = crash shuru ho gaya (blast impact par aayega). false = ground/low unit => turant blast.
function startCrash(u) {
  const T = TYPES[u.type];
  if (!CRASH.enabled || !T || !T.fly) return false;
  const z = u.z || 0;
  if (z < CRASH.minZ) return false;
  const rate = T.jet ? CRASH.fallRate.jet : CRASH.fallRate.heli;
  const dur = Math.max(0.25, z / rate);
  const id = ++wreckSeq;
  let vx = (u.vx || 0) * CRASH.momentum, vy = (u.vy || 0) * CRASH.momentum;
  const sp = Math.hypot(vx, vy);
  if (sp > CRASH.maxCarry) { vx *= CRASH.maxCarry / sp; vy *= CRASH.maxCarry / sp; }
  const spin = T.jet ? 0 : (id % 2 ? 1 : -1) * CRASH.spin; // original: heli ghoomta hai, jet seedha girta hai
  const w = { id, type: u.type, x: u.x, y: u.y, vx, vy, t: 0, dur };
  wrecks.push(w);
  ev('k', Math.round(u.x), Math.round(u.y), u.type, Math.round((Number.isFinite(u.a) ? u.a : 0) * 100), Math.round(z * 10),
    Math.round(spin * 10), Math.round(vx), Math.round(vy), Math.round(dur * 1000), CRASH.driftY, u.owner);
  return true;
}
// Position formula client ke saath same: carry speed linearly 0 tak ghat-ti hai + driftY seedha.
function wreckPos(w, t) {
  const k = t - (t * t) / (2 * w.dur);
  return { x: clamp(w.x + w.vx * k, 0, MAPPX), y: clamp(w.y + w.vy * k + CRASH.driftY * t, 0, MAPPX) };
}
function stepWrecks() {
  if (!wrecks.length) return;
  for (let i = wrecks.length - 1; i >= 0; i--) {
    const w = wrecks[i];
    w.t += DT;
    if (w.t < w.dur) continue;
    const p = wreckPos(w, w.dur);
    ev('d', Math.round(p.x), Math.round(p.y), w.type);
    if (CRASH.impactDamage > 0) {
      for (const id in units) {
        const o = units[id];
        if (o.hp <= 0 || TYPES[o.type].fly) continue;
        const d = Math.hypot(o.x - p.x, o.y - p.y);
        if (d < CRASH.impactRadius + TYPES[o.type].r) dealUnitDamage(o, CRASH.impactDamage * (1 - d / (CRASH.impactRadius + TYPES[o.type].r) * 0.5));
      }
    }
    wrecks.splice(i, 1);
  }
}

// AA tank burst/reload state client ko bhejne ke liye: <0 = reload chal raha (fraction baaki), >0 = burst ka kitna hissa use ho chuka
function bsOf(u) {
  const T = TYPES[u.type];
  if (!T.burst) return 0;
  if ((u.rl || 0) > 0) return -Math.round(u.rl / T.reload * 100) / 100;
  return Math.round(Math.min(1, (u.bt || 0) / T.burst) * 100) / 100;
}

function broadcast() {
  const list = Object.values(units), hash = buildHash(list), rows = {}, brow = {};

  for (const u of list) rows[u.id] = JSON.stringify([
    u.id, u.owner, u.type, Math.round(u.x), Math.round(u.y), Math.ceil(u.hp),
    Math.round(u.a * 100) / 100, Math.round((u.z || 0) * 10),
    u.groupId || 0, Math.round((u.captureProgress || 0) * 100) / 100,
    Math.round((Number.isFinite(u.ta) ? u.ta : u.a) * 100) / 100,
    Math.round((u.vx || 0) * 10) / 10, Math.round((u.vy || 0) * 10) / 10,
    u.jstate || 0, u.passN || 0, u.st || 0,
    bsOf(u), // AA tank: -reload baaki (0..-1) | +burst use hua (0..1)
    whOf(u), // wheeled (APC): [steer*1000, yaw*100, slip*100, pitch*1000, roll*1000, reverse] | 0
    elOf(u) // S-400: launcher elevation 0..1 (0 = laita hua, 1 = 90 deg)
  ]);

  const bl = Object.values(bases);
  for (const b of bl) brow[b.id] = JSON.stringify({
    id: b.id, owner: b.owner, type: b.type || 'home',
    x: b.x, y: b.y, hp: Math.ceil(b.hp),
    defenseHp: Math.ceil(b.defenseHp || 0), r: b.r,
    lv: b.lv || undefined
  });

  const mrow = {};
  for (const b of bl) mrow[b.id] = JSON.stringify({ id: b.id, owner: b.owner, type: b.type || 'home', x: b.x, y: b.y });

  const pl = JSON.stringify(Object.values(players).map((p) => ({ id: p.id, color: p.color, alive: p.alive, name: p.name })));
  const sr = shells.map((s) => (s.fx === 2 || s.fx === 3)
    ? [Math.round(s.x), Math.round(s.y), Math.round(Math.atan2(s.vy, s.vx) * 100), s.fx, s.sp, Math.round(Math.min(1, Math.hypot(s.x - s.ox, s.y - s.oy) / s.d0) * 100) / 100, s.tl, Math.round(s.d0)]
    : [Math.round(s.x), Math.round(s.y), Math.round(Math.atan2(s.vy, s.vx) * 100), s.fx ? 1 : 0]);
  const mr = missiles.map((m) => [m.id, Math.round(m.x), Math.round(m.y), Math.round(m.a * 100), Math.round(m.sp), Math.round((m.z || 0) * 10), m.owner]);

  for (const p of Object.values(players)) {
    if (p.ws.readyState !== 1) continue;
    if (p.ws.bufferedAmount > WS_MAX_BUFFER) { PERF.skipped++; continue; } // client peeche reh gaya: is frame ko skip (pehle se bhar rahe buffer ko aur na badhao)
    const src = [];

    for (const u of list) if (u.owner === p.id) src.push([u.x, u.y, TYPES[u.type].vision]);
    for (const b of ownedBases(p.id)) src.push([b.x, b.y, BASE.vision]);

    const see = (x, y) => {
      if (!FOG.on) return true;
      for (const q of src) {
        const dx = x - q[0], dy = y - q[1];
        if (dx * dx + dy * dy <= q[2] * q[2]) return true;
      }
      return false;
    };

    const vis = new Set();

    if (FOG.on) {
      for (const u of list) {
        if (u.owner === p.id) { vis.add(u.id); continue; }
        if (u.reveal && u.reveal[p.id] > tick) { vis.add(u.id); continue; }
      }

      for (const u of list) if (u.owner === p.id && (TYPES[u.type].spot || TYPES[u.type].spotAir)) {
        const radius = TYPES[u.type].vision, airOnly = !TYPES[u.type].spot; // spotAir (AA radar): sirf air units reveal karta hai
        near(hash, u.x, u.y, Math.ceil(radius / 100), (o) => {
          if (o.owner === p.id || (airOnly && !TYPES[o.type].fly)) return;
          if ((o.x - u.x) ** 2 + (o.y - u.y) ** 2 <= radius * radius) vis.add(o.id);
        });
      }
    }

    let nearbyHeliAudio = 0, nearbyJetAudio = 0;

    if (FOG.on) {
      const observers = [];
      for (const u of list) if (u.owner === p.id) observers.push([u.x, u.y]);
      for (const b of ownedBases(p.id)) observers.push([b.x, b.y]);

      const hearingDistance = 720;
      for (const h of list) {
        if (!TYPES[h.type].fly || h.owner === p.id || vis.has(h.id)) continue;
        const isJet = !!TYPES[h.type].jet;
        if (isJet && (h.z || 0) < 3) continue; // runway/hangar pe jet ka engine sound nahi
        let n2 = Infinity;
        for (const [ox, oy] of observers) { const ax = h.x - ox, ay = h.y - oy, d2 = ax * ax + ay * ay; if (d2 < n2) n2 = d2; }
        const nearest = Math.sqrt(n2);
        const hd = TYPES[h.type].stealth ? hearingDistance * 0.5 : hearingDistance; // stealth jet halka awaaz
        if (nearest < hd) {
          const lvl = 1 - nearest / hd;
          if (isJet) nearbyJetAudio = Math.max(nearbyJetAudio, lvl); else nearbyHeliAudio = Math.max(nearbyHeliAudio, lvl);
        }
      }
    }

    const us = [], bs = [];
    for (const u of list) if ((!FOG.on || vis.has(u.id)) && !stealthHidden(u, p.id)) us.push(rows[u.id]);
    for (const b of bl) {
      // Never reveal remote neutral/enemy base coordinates on the minimap before discovery.
      if (b.owner === p.id || !FOG.on || (FOG.revealBases && see(b.x, b.y))) bs.push(brow[b.id]);
    }

    const tr = [], sn = [];
    for (const cell of dirty) treesFor(p, see, tr, cell);
    const nc = Math.min(FALL.catchUp, touchedList.length);
    for (let k = 0; k < nc; k++) treesFor(p, see, tr, touchedList[p.tc++ % touchedList.length]);
    for (const q of sndQ) if (q.length >= 6 && see(q[3], q[4])) sn.push(q);

    const groups = groupSummary(p.id);
    const me = JSON.stringify({
      res: Object.fromEntries(RES_KEYS.map((k) => [k, Math.floor(p.res[k])])),
      titanium: Math.floor(p.titanium),
      queue: p.queue.map((q) => ({ type: q.type, left: Math.ceil(q.left), at: q.at, baseId: q.baseId })),
      groupCount: groups.size, groupLimit: groupLimitFor(p.id),
      baseCount: ownedBases(p.id).length,
      mil: militaryUsed(p), milCap: MIL_CAP,
      freeSteel: p.freeSteelDay !== Math.floor(Date.now() / 86400000),
      accel: ownedBases(p.id).filter((b) => b.accel && b.accel.until > Date.now()).map((b) => ({ baseId: b.id, res: b.accel.res, left: Math.ceil((b.accel.until - Date.now()) / 1000) }))
    });

    // `bases` remains fog-filtered for world rendering and interaction.
    // `mapBases` contains ONLY bases that have actually spawned (Object.values(bases));
    // it intentionally excludes future baseSites, so the minimap reveals a marker
    // immediately after spawn, but never leaks upcoming spawn coordinates.
    const mapBaseRows = bl.map((b) => mrow[b.id]); // minimap ko sirf id/owner/type/x/y chahiye; enemy base ka hp/level fog ke andar hi rahe
    p.ws.send('{"type":"state","units":[' + us.join(',') + '],"bases":[' + bs.join(',') + '],"mapBases":[' + mapBaseRows.join(',') + '],"shells":' +
      JSON.stringify(sr.filter((q) => see(q[0], q[1]))) +
      ',"missiles":' + JSON.stringify(mr.filter((q) => see(q[1], q[2]))) +
      ',"players":' + pl + ',"ev":' + JSON.stringify(events.filter((e) => see(e[1], e[2]))) +
      ',"heliAudio":' + nearbyHeliAudio.toFixed(3) +
      ',"jetAudio":' + nearbyJetAudio.toFixed(3) +
      ',"' + PROTO.trees + '":' + JSON.stringify(tr) +
      ',"' + PROTO.snd + '":' + JSON.stringify(sn) + ',"me":' + me + '}');
  }

  events = [];
  dirty.clear();
  sndQ = [];
}

if (process.env.HEADLESS) {
  // test harness: server start kiye bina step() ko manually chalane ke liye
  module.exports = { step, broadcast, units, bases, players, TYPES, BASE, BUILD, FOG, handleCommand, createPlayer, newUnit, wss, getTick: () => tick, groupSummary, groupLimitFor };
} else {
  setInterval(() => { // dead/zombie connection (wifi gaya, tab freeze) ka player+base atka na rahe
    for (const w of wss.clients) { if (!w.isAlive) { w.terminate(); continue; } w.isAlive = false; try { w.ping(); } catch (e) {} }
  }, parseInt(process.env.HEARTBEAT_MS || '15000', 10));
  setInterval(() => {
    const t0 = process.hrtime.bigint();
    step();
    const t1 = process.hrtime.bigint();
    const stepMs = Number(t1 - t0) / 1e6;
    let bcMs = 0;
    if (tick % 2 === 0) { broadcast(); bcMs = Number(process.hrtime.bigint() - t1) / 1e6; PERF.bc += bcMs; if (bcMs > PERF.maxBc) PERF.maxBc = bcMs; }
    PERF.n++; PERF.step += stepMs; if (stepMs > PERF.maxStep) PERF.maxStep = stepMs;
    if (stepMs + bcMs > 1000 * DT) PERF.slow++;
    const now = Date.now();
    if (now - PERF.last >= 30000) {
      if (PERF.always || PERF.slow || PERF.skipped) {
        console.log('[perf 30s] step avg/max ' + (PERF.step / PERF.n).toFixed(1) + '/' + PERF.maxStep.toFixed(1) + ' ms | broadcast avg/max ' + (PERF.bc / Math.max(1, PERF.n / 2)).toFixed(1) + '/' + PERF.maxBc.toFixed(1) +
          ' ms | slow ticks (>' + (1000 * DT).toFixed(0) + 'ms): ' + PERF.slow + ' | skipped frames (slow clients): ' + PERF.skipped +
          ' | units ' + Object.keys(units).length + ' | players ' + Object.keys(players).length);
      }
      PERF.n = 0; PERF.step = 0; PERF.bc = 0; PERF.maxStep = 0; PERF.maxBc = 0; PERF.slow = 0; PERF.skipped = 0; PERF.last = now;
    }
  }, 1000 * DT);
  server.listen(PORT, () => {
    console.log(
      'RTS APC / Multi-Heli / Jet server: http://localhost:' + PORT +
      ' | Neutral base sites: ' + baseSites.length + ' (up to ' + BASE_SPAWN.maxHeli + ' heli + ' + BASE_SPAWN.maxHome + ' home + ' + BASE_SPAWN.maxAir + ' air)'
    );
  });
}