# Cases of the airlock's check

**This file is normative.** It is part of [the contract of the airlock](tre-airlock.md#the-check).
The unit test of the check reads every case from the table. A change of the check changes this
table in the same pull request.

Content is written as in a JSON text. The result is the one word that the requester sees, or
"passes" when there is no finding. These cases stand in the test itself: bytes that are not UTF-8, and
200,000 opening brackets, both `form`; two files in one export, the first with a small count and the
second with a blank line, `form`; and a table of 50 columns, which passes, and of 51, `form`.

| File | Content | Result |
|---|---|---|
| by-year.csv | `year,n\n2019,1200\n2020,<10\n2021,0\n` | passes |
| model.csv | `term,estimate,se,p_value,n\n(Intercept),-1.234,0.12,1.2e-10,5321\nage 65+,0.5,0.1,0.03,5321\n` | passes |
| concepts.csv | `condition_concept_id,concept_name,person_count,pct\n201826,\"Type 2 diabetes, unspecified\",532,3.1\n` | passes |
| drugs.csv | `concept_name,n\n24 HR metformin hydrochloride 500 MG Extended Release Oral Tablet,40\n` | passes |
| periods.csv | `index_year,index_quarter,index_month,index_week,n\n2020,2020-Q1,2020-03,2020-W09,40\n` | passes |
| bands.csv | `age_group,sex,n\n18-29,F,40\n>=80,M,12\nTh\u00fcringen,F,10\n` | passes |
| words.csv | `category,n\nseparated 10,40\ndecile 10,40\n<18,40\n` | passes |
| crlf.csv | `year,n\r\n2020,12\r\n` | passes |
| no-final-newline.csv | `year,n\n2020,12` | passes |
| by-year.json | `[{\"year\": 2020, \"n\": 12}, {\"year\": 2021, \"n\": null}]` | passes |
| text.json | `[{\"sex\": \"F\", \"n\": \"<10\"}]` | passes |
| exponent-upper.csv | `p_value,n\n1.2E-10,40\n` | passes |
| band-of-decimals.csv | `bmi_band,n\n18.5-24.9,40\n0.5 - 1.0 mg,40\n` | passes |
| label-months.csv | `category,n\nMarch 2020,40\n2020 March,40\nmarker 12,40\n` | passes |
| camel.csv | `personCount\n20\n` | `form` |
| row-numbers.csv | `\"\",n\n1,20\n` | `form` |
| twice.csv | `n,n\n10,20\n` | `form` |
| header-only.csv | `year,n\n` | `form` |
| ragged.csv | `year,n\n2020\n` | `form` |
| blank-line.csv | `year,n\n\n2020,12\n` | `form` |
| open-quote.csv | `year,n\n\"2020,12\n` | `form` |
| bare-return.csv | `year,n\n2020,12\r2021,3\n` | `form` |
| break-in-cell.csv | `sex,n\n\"F\nM\",12\n` | `form` |
| bom.csv | `\ufeffyear,n\n2020,12\n` | `form` |
| tab.csv | `sex,n\nF\tM,12\n` | `form` |
| rlo.csv | `sex,n\nF\u202e,12\n` | `form` |
| cyrillic.csv | `sex,n\n\u0430,12\n` | `form` |
| twice.json | `[{\"n\": 12, \"n\": 3}]` | `form` |
| object.json | `{\"n\": 12}` | `form` |
| nested.json | `[{\"n\": {\"n\": 12}}]` | `form` |
| lists.json | `[[\"n\"], [3]]` | `form` |
| numbers.json | `[1001, 1002]` | `form` |
| empty.json | `[]` | `form` |
| empty-list.json | `[{\"n\": []}]` | `form` |
| true.json | `[{\"n\": true}]` | `form` |
| nan.json | `[{\"age_mean\": NaN}]` | `form` |
| other-keys.json | `[{\"n\": 12}, {\"count\": 12}]` | `form` |
| other-order.json | `[{\"year\": 2020, \"n\": 12}, {\"n\": 12, \"year\": 2020}]` | `form` |
| date-key.json | `[{\"2020-03-01\": 50}]` | `form` |
| broken.json | `[{\"n\": 12}` | `form` |
| trailing.json | `[{\"n\": 12}] x` | `form` |
| person.csv | `person_id,n\n17,20\n` | `columns` |
| unnamed.csv | `x,n\n17,20\n` | `columns` |
| patients.csv | `patients\n3\n` | `columns` |
| total.csv | `total\n30\n` | `columns` |
| maximum.csv | `age_max\n97\n` | `columns` |
| source.csv | `person_source_value,n\na,20\n` | `columns` |
| birth.csv | `date_of_birth,n\n1970,50\n` | `columns` |
| person.json | `[{\"person_id\": 17}]` | `columns` |
| person-second.csv | `n,person_id\n3,17\n` | `columns` |
| person-first.csv | `person_id,n\n17,3\n` | `columns` |
| three-point-zero.csv | `n\n3.0\n` | `values` |
| zero-three.csv | `n\n03\n` | `values` |
| plus.csv | `n\n+12\n` | `values` |
| minus.csv | `n\n-12\n` | `values` |
| almost-ten.csv | `n\n9.99999999999999999\n` | `values` |
| exponent.csv | `n\n3e0\n` | `values` |
| percent.csv | `n\n3 (0.5%)\n` | `values` |
| less-than-five.csv | `n\n<5\n` | `values` |
| range.csv | `n\n1-3\n` | `values` |
| word.csv | `n\nthree\n` | `values` |
| missing.csv | `n\nNA\n` | `values` |
| space.csv | `n\n 12\n` | `values` |
| thousands.csv | `n\n\"1,200\"\n` | `values` |
| day.csv | `week,n\n2020-03-01,40\n` | `values` |
| year-is-id.csv | `year,n\n10017,40\n` | `values` |
| month-13.csv | `month,n\n2020-13,40\n` | `values` |
| label-number.csv | `category,n\n1001,40\n` | `values` |
| label-id.csv | `category,n\nperson 10017,40\n` | `values` |
| label-date.csv | `category,n\nseen 2020-03-01,40\n` | `values` |
| label-date-2.csv | `category,n\n1/3/2020,40\n` | `values` |
| label-date-3.csv | `category,n\n1 Mar 2020,40\n` | `values` |
| label-date-4.csv | `category,n\nMarch 1 2020,40\n` | `values` |
| label-date-5.csv | `category,n\n20200301,40\n` | `values` |
| label-mail.csv | `category,n\na@example.org,40\n` | `values` |
| formula.csv | `category,n\n=1+1,40\n` | `values` |
| long-label.csv | `category,n\nxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx,40\n` | `values` |
| many-digits.csv | `age_mean\n51.12345678901\n` | `values` |
| nan.csv | `age_mean\nNaN\n` | `values` |
| suppressed-mean.csv | `age_mean\n<10\n` | `values` |
| concept-text.csv | `concept_id,n\nabc,40\n` | `values` |
| three-point-zero.json | `[{\"n\": 3.0}]` | `values` |
| escaped.json | `[{\"sex\": \"F\\u200b\", \"n\": 12}]` | `values` |
| value-before-count.csv | `n,age_mean\n3,NaN\n` | `values` |
| label-date-6.csv | `category,n\n2020_03_01,40\n` | `values` |
| label-date-7.csv | `category,n\n2020-03/01,40\n` | `values` |
| label-date-8.csv | `category,n\n\"1, 3, 2020\",40\n` | `values` |
| label-date-9.csv | `category,n\nMarch 1st,40\n` | `values` |
| label-date-10.csv | `category,n\n1st of March,40\n` | `values` |
| label-date-11.csv | `category,n\n1_Mar_20,40\n` | `values` |
| label-date-12.csv | `category,n\n1.3.2020-2.4.2020,40\n` | `values` |
| label-date-13.csv | `category,n\n01.03-2020,40\n` | `values` |
| small.csv | `year,n\n2020,3\n` | `small-count` |
| one.csv | `year,n\n2020,1\n` | `small-count` |
| nine.csv | `year,n_persons\n2020,9\n` | `small-count` |
| small.json | `[{\"n\": 3}]` | `small-count` |
| two.csv | `year,n\n2020,2\n` | `small-count` |
| four.csv | `year,n\n2020,4\n` | `small-count` |
| five.csv | `year,n\n2020,5\n` | `small-count` |
| six.csv | `year,n\n2020,6\n` | `small-count` |
| seven.csv | `year,n\n2020,7\n` | `small-count` |
| eight.csv | `year,n\n2020,8\n` | `small-count` |
| large-count.csv | `n\n999999999999\n` | passes |
| larger-count.csv | `n\n1000000000000\n` | `values` |
| no-key.json | `[{}]` | `form` |
| no-key-second.json | `[{\"n\": 12}, {}]` | `form` |
| quarter-as-year.csv | `year,n\n2020-Q1,40\n` | passes |
| month-alone.csv | `month,n\n3,40\n` | `values` |
| week-54.csv | `week,n\n2020-W54,40\n` | `values` |
| rank-zero.csv | `decile,n\n0,40\n` | `values` |
| plus-mean.csv | `age_mean\n+1\n` | `values` |
| mean-from-zero.csv | `age_mean\n01\n` | `values` |
| mean-point.csv | `age_mean\n.5\n` | `values` |
| mean-widest.csv | `age_mean\n-123456789012.123456e-12\n` | passes |
| mean-exponent.csv | `age_mean\n1e100\n` | `values` |
| concept-from-zero.csv | `concept_id,n\n01,40\n` | `values` |
| band-one-decimal.csv | `category,n\n1.2-3.4,40\n` | passes |
| band-three-decimals.csv | `category,n\n1.234-5.678,40\n` | `values` |
| band-of-thousands.csv | `category,n\n1000.5-2000.5,40\n` | `values` |
| band-of-three.csv | `category,n\n1.2-3.4-5.6,40\n` | `values` |
| label-months-2.csv | `category,n\nMay 2020,40\nmaybe 3,40\n12 months,40\n1/3,40\n` | passes |
| label-date-14.csv | `category,n\n3 may,40\n` | `values` |
| label-date-15.csv | `category,n\nSept 3,40\n` | `values` |
| underscores.csv | `n__\n12\n<10\n` | passes |
| label-date-16.csv | `category,n\n\u017fept 3,40\n` | `values` |
| label-months-3.csv | `category,n\n1 May\u017f,40\n1 May\u0130,40\n1 May\u0131,40\n` | passes |
