import mongoose from 'mongoose';
import bcrypt from 'bcryptjs';

// Instructor Portal account.
//
// Field visibility:
//   PUBLIC  -> name, username, department, role   (safe to return to clients)
//   PRIVATE -> password (bcrypt hash), apiKey, privateEmail, privatePhone
//
// Private fields use `select: false`, so no query returns them unless the code
// explicitly asks for them with `.select('+field')`. The toJSON/toObject
// transform is a second safety net in case a document is serialized directly.
const SECRET_FIELDS = ['password', 'apiKey', 'privateEmail', 'privatePhone'];

function stripSecrets(_doc, ret) {
  for (const f of SECRET_FIELDS) delete ret[f];
  delete ret.__v;
  return ret;
}

const instructorSchema = new mongoose.Schema(
  {
    name: { type: String, required: true, trim: true },
    username: { type: String, required: true, unique: true, trim: true },
    // Stores the bcrypt hash only, never the plain-text password.
    password: { type: String, required: true, select: false },
    department: { type: String, trim: true },
    role: { type: String, enum: ['instructor', 'superadmin'], default: 'instructor' },

    // Sensitive fields: never selected by default.
    apiKey: { type: String, select: false },
    privateEmail: { type: String, select: false },
    privatePhone: { type: String, select: false }
  },
  {
    timestamps: true,
    toJSON: { transform: stripSecrets },
    toObject: { transform: stripSecrets }
  }
);

// Hash the password whenever it is set or changed. This runs on save()/create().
// insertMany() skips it, so the seed script uses create().
instructorSchema.pre('save', async function hashPassword(next) {
  if (!this.isModified('password')) return next();
  try {
    this.password = await bcrypt.hash(this.password, 12);
    next();
  } catch (err) {
    next(err);
  }
});

instructorSchema.methods.comparePassword = function comparePassword(candidate) {
  return bcrypt.compare(candidate, this.password);
};

export const INSTRUCTOR_SECRET_FIELDS = SECRET_FIELDS;
export const Instructor = mongoose.model('Instructor', instructorSchema);
