import Joi from 'joi';
import bcrypt from 'bcryptjs';
import { Instructor } from '../models/Instructor.js';

// =============================================================================
//  INSTRUCTOR PORTAL CONTROLLER  —  hardened against NoSQL injection
// =============================================================================
//
// Defense in depth:
//   1. express-mongo-sanitize (app.js) removes every key that starts with `$`
//      or contains `.` from req.body / req.query / req.params, so operators
//      like $ne, $gt, $regex and $where never reach this code.
//   2. Joi (here) checks the SHAPE and TYPE of the input: credentials must be
//      plain strings, and search accepts only an allow-list of string fields.
//   3. The login query uses Mongoose's `sanitizeFilter`, which wraps any
//      remaining operator object in $eq so it is treated as a literal value.
//      (Search builds its own filter from validated strings instead.)
//   4. Passwords are bcrypt hashes compared in application code, never matched
//      inside the database query, so $regex has nothing to leak.
//   5. Secret fields are `select: false` and responses use explicit allow-lists.
// =============================================================================

// Fields that are safe to show to anyone (same as the public directory).
const DIRECTORY_FIELDS = 'name department role';

// What a logged-in instructor gets back about themselves.
function publicProfile(doc) {
  return {
    id: doc._id.toString(),
    name: doc.name,
    username: doc.username,
    department: doc.department,
    role: doc.role
  };
}

// ---- Validation schemas -----------------------------------------------------

const loginSchema = Joi.object({
  username: Joi.string().trim().min(1).max(64).required(),
  password: Joi.string().min(1).max(128).required()
});

// A search field must be a plain string. Anything else (an object left over
// after sanitizing, such as `role[$ne]=x` becoming `role: {}`, or an array) is
// dropped instead of reaching the query.
const searchString = Joi.alternatives().try(
  Joi.string().trim().max(100),
  Joi.any().strip()
);

const searchSchema = Joi.object({
  name: searchString,
  department: searchString,
  role: searchString
}).options({ stripUnknown: true }); // ignore any other query param

// Escape regex metacharacters so user text is matched literally.
function escapeRegex(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

// Used when the username does not exist, so the response takes about as long
// as a real password check. This stops timing-based username enumeration.
const DUMMY_HASH = bcrypt.hashSync('timing-equalizer-not-a-real-password', 12);

// ---- Handlers ---------------------------------------------------------------

// POST /api/instructors/login
export async function loginInstructor(req, res, next) {
  try {
    const { value, error } = loginSchema.validate(req.body, { stripUnknown: true });
    if (error) {
      // Same response for every malformed payload, so it can't be used as an oracle.
      return res.status(400).json({ message: 'username and password must be non-empty strings' });
    }

    // Look up by username ONLY. The password is never part of the DB query.
    const instructor = await Instructor.findOne({ username: value.username })
      .setOptions({ sanitizeFilter: true })
      .select('+password');

    const passwordOk = instructor
      ? await instructor.comparePassword(value.password)
      : await bcrypt.compare(value.password, DUMMY_HASH).then(() => false);

    if (!instructor || !passwordOk) {
      return res.status(401).json({ message: 'Invalid credentials' });
    }
    return res.json({ instructor: publicProfile(instructor) });
  } catch (err) {
    next(err);
  }
}

// GET /api/instructors
// Public directory: only safe fields.
export async function getDirectory(req, res, next) {
  try {
    const instructors = await Instructor.find()
      .select(DIRECTORY_FIELDS)
      .sort({ name: 1 })
      .lean();
    res.json({ instructors });
  } catch (err) {
    next(err);
  }
}

// GET /api/instructors/search?name=&department=&role=
export async function searchInstructors(req, res, next) {
  try {
    const { value, error } = searchSchema.validate(req.query);
    if (error) return res.status(400).json({ message: 'Invalid search parameters' });

    // The filter is built from validated strings only. The client never
    // supplies the filter object itself.
    const filter = {};
    if (value.name) {
      // Case-insensitive "contains". The regex comes from escaped text, so
      // the user cannot inject regex syntax.
      filter.name = { $regex: escapeRegex(value.name), $options: 'i' };
    }
    if (value.department) {
      filter.department = { $regex: `^${escapeRegex(value.department)}$`, $options: 'i' };
    }
    if (value.role) filter.role = value.role;

    const instructors = await Instructor.find(filter)
      .select(DIRECTORY_FIELDS) // allow-list: secrets are never returned
      .sort({ name: 1 })
      .limit(50)
      .lean();

    res.json({ count: instructors.length, instructors });
  } catch (err) {
    next(err);
  }
}
