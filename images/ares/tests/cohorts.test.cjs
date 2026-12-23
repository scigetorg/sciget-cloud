// Runs the patched SPA store against the files charts/omop/files/ares_cohorts.R
// publishes. Executed in the image build, from the Ares source root.
const assert = require("node:assert/strict");
const path = require("node:path");
const esbuild = require(require.resolve("esbuild", { paths: [process.cwd(), path.resolve("frontend")] }));

function loadModule(entry) {
  const { outputFiles } = esbuild.buildSync({
    entryPoints: [path.resolve("frontend/src", entry)],
    bundle: true,
    format: "cjs",
    platform: "node",
    write: false,
    alias: { "@": path.resolve("frontend/src") },
    loader: { ".vue": "empty", ".css": "empty", ".png": "empty", ".svg": "empty" },
    logLevel: "error",
  });
  const module = { exports: {} };
  new Function("module", "exports", "require", outputFiles[0].text)(module, module.exports, require);
  return module.exports;
}
const load = (entry) => loadModule(entry).default;

// 1. The Cohorts report is offered only for releases that publish cohorts.
const explorer = load("widgets/explorer/model/store/explorer.module.ts");
function reportNames(release, folder = "Data Source Release") {
  return explorer.getters
    .getFilteredReports(
      explorer.state,
      { getSelectedFolder: { name: folder }, getSelectedRelease: release },
      {},
    )
    .map((report) => report.name);
}
assert.ok(reportNames({ count_cohorts: 1 }).includes("Cohorts"));
for (const release of [{ count_cohorts: 0 }, {}, null, undefined]) {
  const names = reportNames(release);
  assert.ok(!names.includes("Cohorts"), `Cohorts offered for ${JSON.stringify(release)}`);
  assert.ok(names.includes("Person") && names.includes("Data Quality"));
}
assert.ok(reportNames(null, "Data Network").includes("Overview"));

// 2. Published CSVs satisfy the drilldown: names, percentages and box plots.
const csvParse = load("processes/exploreReports/model/store/preprocessing/csvParse.ts");
const cohorts = load("processes/exploreReports/model/store/postprocessing/cohorts.ts");
const chart = load(
  "pages/reports/release/CohortsTable/components/CohortDrilldownReport/reports/timeDistribution/timeDistribution.ts",
);
const characterization = csvParse(
  '"cohort_id","cohort_name","covariate_name","concept_id","analysis_name","domain_id","temporal_choice","mean","sd"\n' +
    '"1","First aspirin","gender = FEMALE","8532","DemographicsGender","Demographics","","0.508563","0.499927"\n',
);
const distribution = csvParse(
  '"cohort_id","cohort_name","covariate_name","mean","sd","min_value","p_10_value","p_25_value","median_value","p_75_value","p_90_value","max_value"\n' +
    '"1","First aspirin","observation time (days) prior to index","1666.67","2216.21","29","210","390","929","1866","4199","21660"\n' +
    '"1","First aspirin","observation time (days) after index","21387.4","5802.19","2954","14580","17554","20566","24744","29179","39949"\n' +
    '"1","First aspirin","time (days) between cohort start and end","3471.83","4924.57","0","0","0","1131","5391","10521","28381"\n',
);
const breakdown = csvParse(
  '"cohort_id","concept_id","concept_name","domain_field","vocabulary_id","subject_count","concept_count"\n',
);
assert.deepEqual([...breakdown], []);
const files = loadModule("shared/config/files.ts");
const report = cohorts({
  [files.COHORT_CHARACTERIZATION]: characterization,
  [files.COHORT_INDEX_EVENT_BREAKDOWN]: breakdown,
  [files.COHORT_TEMPORAL_COVARIATE_DISTRIBUTION]: distribution,
});
assert.equal(report.characterizationTable[0].mean, 0.508563);
assert.equal(report.characterizationTable[0].temporal_choice, "N/A");
assert.equal(report.timeDistribution.length, 3);
assert.deepEqual(
  chart({ data: [report.timeDistribution[0]] }).series[0].data,
  [[210, 390, 929, 1866, 4199]],
);

console.log("cohorts.test.cjs: all checks passed");
