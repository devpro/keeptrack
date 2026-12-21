// One-off data migration: a share grant's `included_categories` and `editable_categories` were stored as the numbers of the `ShareCategory` enum.
// They are member names after the migration, like every other stored enum.
// A number means another category as soon as the enum is reordered, so a grant would silently expose something its owner never shared.
//
// The names below are the enum's order at the time the numbers were written.
// They are frozen here on purpose, and never follow a later change of the enum.
//
// The application reads both shapes, so it can run before or after its deployment, but always before any change to the enum's order.
//
// Idempotent: it only touches documents that still hold a number, and leaves the names of a partly migrated list as they are.
// A number outside the list is kept and reported, rather than guessed.
//
// Run once per environment with grants older than this change, for example:
//   mongosh "mongodb://localhost:27017/keeptrack_dev" scripts/migrate-share-categories-to-names.js
const categoryNames = ["Movies", "TvShows", "Books", "Albums", "VideoGames", "Collectibles", "Gears", "Cars", "Houses", "Health"];

function migrate(field) {
  const toName = {
    $cond: [
      { $and: [{ $isNumber: "$$category" }, { $gte: ["$$category", 0] }, { $lt: ["$$category", categoryNames.length] }] },
      { $arrayElemAt: [categoryNames, "$$category"] },
      "$$category"
    ]
  };
  const result = db.share.updateMany(
    { [field]: { $elemMatch: { $type: "number" } } },
    [{ $set: { [field]: { $map: { input: `$${field}`, as: "category", in: toName } } } }]
  );
  print(`share.${field}: migrated ${result.modifiedCount} document(s)`);

  const unknown = db.share.countDocuments({ [field]: { $elemMatch: { $type: "number" } } });
  if (unknown > 0) print(`share.${field}: ${unknown} document(s) still hold an unknown number, left as is`);
}

migrate("included_categories");
migrate("editable_categories");
