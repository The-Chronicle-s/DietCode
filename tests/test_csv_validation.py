"""Mandatory CSV header normalization, validation, demo CSV, and encryption tests."""

import tempfile
import unittest

from crypto_security import AdvancedKMSProvider
from secure_workflow import (
    BalancedPaperGenerator,
    SplitQuestionVault,
    WorkflowDatabase,
    generate_demo_biology_csv,
    parse_and_validate_csv,
)


class TestCSVValidationAndProtection(unittest.TestCase):
    @staticmethod
    def _row(idx: int = 1) -> str:
        return (
            f"Q-{idx},Cell Biology,SETTER-01,3,1,"
            f"What is organelle {idx}?,Mitochondria,Ribosome,Nucleus,Golgi,A,Ref {idx}\n"
        )

    def test_01_standard_csv_headers(self) -> None:
        csv_text = (
            "question_id,topic,setter_id,difficulty,marks,question_text,option_A,option_B,option_C,option_D,correct_option,explanation\n"
            + self._row(1)
        )
        records, rep = parse_and_validate_csv(csv_text, enforce_standard_3000=False)
        self.assertTrue(rep.valid)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["topic"], "Cell Biology")
        self.assertEqual(records[0]["difficulty"], 3)

    def test_02_capitalised_headers(self) -> None:
        csv_text = (
            "Question_ID,Topic,Setter_ID,Difficulty,Marks,Question_Text,Option_A,Option_B,Option_C,Option_D,Correct_Option,Explanation\n"
            + self._row(2)
        )
        records, rep = parse_and_validate_csv(csv_text, enforce_standard_3000=False)
        self.assertTrue(rep.valid)
        self.assertEqual(records[0]["topic"], "Cell Biology")
        self.assertEqual(records[0]["difficulty"], 3)

    def test_03_alternative_supported_header_names(self) -> None:
        csv_text = (
            "qid,topic_name,setter,difficulty_level,mark,question,option a,option b,option c,option d,correct_answer,rationale\n"
            + self._row(3)
        )
        records, rep = parse_and_validate_csv(csv_text, enforce_standard_3000=False)
        self.assertTrue(rep.valid)
        self.assertEqual(records[0]["question_id"], "Q-3")
        self.assertEqual(records[0]["topic"], "Cell Biology")
        self.assertEqual(records[0]["difficulty"], 3)
        self.assertEqual(records[0]["correct_option"], "A")

    def test_04_utf8_bom_handled(self) -> None:
        csv_text = (
            "\ufeffTopic,Difficulty,Question ID,Setter ID,Marks,Question,Option A,Option B,Option C,Option D,Correct Answer\n"
            "Genetics,4,Q-4,SETTER-02,1,What is DNA?,Polymer,Lipid,Sugar,Salt,A\n"
        )
        records, rep = parse_and_validate_csv(csv_text, enforce_standard_3000=False)
        self.assertTrue(rep.valid)
        self.assertEqual(records[0]["topic"], "Genetics")
        self.assertEqual(records[0]["difficulty"], 4)

    def test_05_whitespace_in_headers(self) -> None:
        csv_text = (
            "  question_id ,  topic  , setter_id ,  difficulty , marks , question_text , option_A , option_B , option_C , option_D , correct_option \n"
            "Q-5,Ecology,SETTER-03,2,1,What is a biome?,Ecosystem,Cell,Atom,Gene,A\n"
        )
        records, rep = parse_and_validate_csv(csv_text, enforce_standard_3000=False)
        self.assertTrue(rep.valid)
        self.assertEqual(records[0]["topic"], "Ecology")
        self.assertEqual(records[0]["difficulty"], 2)

    def test_06_missing_topic_column_rejected(self) -> None:
        csv_text = (
            "question_id,setter_id,difficulty,marks,question_text,option_A,option_B,option_C,option_D,correct_option\n"
            "Q-6,SETTER-01,3,1,Sample?,A,B,C,D,A\n"
        )
        _, rep = parse_and_validate_csv(csv_text, enforce_standard_3000=False)
        self.assertFalse(rep.valid)
        self.assertTrue(any(e["field"] == "topic" and "Missing required CSV column" in e["error"] for e in rep.errors))

    def test_07_missing_difficulty_column_rejected(self) -> None:
        csv_text = (
            "question_id,topic,setter_id,marks,question_text,option_A,option_B,option_C,option_D,correct_option\n"
            "Q-7,Ecology,SETTER-01,1,Sample?,A,B,C,D,A\n"
        )
        _, rep = parse_and_validate_csv(csv_text, enforce_standard_3000=False)
        self.assertFalse(rep.valid)
        self.assertTrue(any(e["field"] == "difficulty" and "Missing required CSV column" in e["error"] for e in rep.errors))

    def test_08_invalid_difficulty_values_rejected(self) -> None:
        csv_text = (
            "question_id,topic,setter_id,difficulty,marks,question_text,option_A,option_B,option_C,option_D,correct_option\n"
            "Q-8a,Ecology,SETTER-01,0,1,Sample 1?,A,B,C,D,A\n"
            "Q-8b,Ecology,SETTER-01,6,1,Sample 2?,A,B,C,D,A\n"
            "Q-8c,Ecology,SETTER-01,unknown_band,1,Sample 3?,A,B,C,D,A\n"
        )
        _, rep = parse_and_validate_csv(csv_text, enforce_standard_3000=False)
        self.assertFalse(rep.valid)
        self.assertEqual(rep.rejected_count, 3)
        self.assertTrue(all(e["field"] == "difficulty" for e in rep.errors))

    def test_09_demo_csv_generation_and_validation(self) -> None:
        csv_text = generate_demo_biology_csv()
        records, rep = parse_and_validate_csv(csv_text, enforce_standard_3000=True)
        self.assertTrue(rep.valid)
        self.assertEqual(rep.total_rows, 3000)
        self.assertEqual(rep.accepted_count, 3000)
        self.assertEqual(rep.rejected_count, 0)
        self.assertEqual(len(rep.topic_distribution), 10)
        self.assertEqual(rep.setter_count, 40)
        self.assertEqual(len(records), 3000)

    def test_10_upload_protection_and_encryption_of_valid_csv(self) -> None:
        # Replace header line with BOM + capitalised/alternative names to verify end-to-end compatibility
        demo_lines = generate_demo_biology_csv().splitlines()
        alt_header = "\ufeffQuestion ID,Topic Name,Setter ID,Difficulty Level,Marks,Question,Option A,Option B,Option C,Option D,Correct Answer,Explanation"
        csv_text = "\n".join([alt_header] + demo_lines[1:]) + "\n"

        records, rep = parse_and_validate_csv(csv_text, enforce_standard_3000=True)
        self.assertTrue(rep.valid)

        with tempfile.TemporaryDirectory() as tmpdir:
            db = WorkflowDatabase(f"{tmpdir}/wf.db")
            kms = AdvancedKMSProvider()
            vault = SplitQuestionVault(kms, version="v1", db=db)
            summary = vault.ingest_and_encrypt(records, enforce_standard_3000=True, source_filename="alt_3000.csv")
            self.assertEqual(summary.status_banner, "QUESTION BANK PROTECTED SUCCESSFULLY")
            self.assertEqual(summary.verification_status, "VERIFIED")
            self.assertEqual(summary.total_questions, 3000)
            pt = vault.decrypt_question_authorized("BIO-0001")
            self.assertIn("question_text", pt)
            db.close()

    def test_11_complete_31_column_schema_and_metadata_preservation(self) -> None:
        header = (
            "question_id,topic_id,topic_name,subtopic,setter_id,question_version,question_status,"
            "question_text,option_A,option_B,option_C,option_D,correct_option,explanation,"
            "source_reference,difficulty_band,cognitive_level,estimated_time_seconds,marks,negative_marks,"
            "learning_outcome,tags,estimated_difficulty_score,calibrated_p_value,discrimination_index,"
            "calibration_status,content_hash_sha256,created_at,updated_at,approval_status,approval_reference\n"
        )
        bands = ["Very Easy", "Easy", "Medium", "Hard", "Very Hard"]
        rows = []
        idx = 0
        for t in range(1, 11):
            for q in range(300):
                idx += 1
                s = ((idx - 1) % 40) + 1
                band = bands[(q // 60) % 5]
                corr = ("A", "B", "C", "D")[(idx - 1) % 4]
                h = f"{idx:064x}"
                rows.append(
                    f"FULL-{idx:04d},TOP-{t:02d},Topic Name {t},Sub-{t},SETTER-{s:02d},v2,ACTIVE,"
                    f"Full schema question {idx}?,Alpha {idx},Beta {idx},Gamma {idx},Delta {idx},{corr},Exp {idx},"
                    f"NCERT-Ch{t},{band},Application,90,1,0.25,"
                    f"LO-{t},biology;neet,0.55,0.62,0.38,"
                    f"CALIBRATED,{h},2026-01-01T00:00:00Z,2026-01-02T00:00:00Z,APPROVED,APR-{idx:04d}\n"
                )
        csv_text = header + "".join(rows)
        records, rep = parse_and_validate_csv(csv_text, enforce_standard_3000=True)
        self.assertTrue(rep.valid, rep.errors)
        self.assertEqual(len(records), 3000)
        self.assertEqual(records[0]["topic"], "Topic Name 1")
        self.assertEqual(records[0]["difficulty"], 1)
        self.assertEqual(records[0]["options"], ["Alpha 1", "Beta 1", "Gamma 1", "Delta 1"])
        self.assertEqual(records[0]["correct_answer"], "Alpha 1")
        self.assertEqual(records[0]["extra_metadata"]["difficulty_band"], "Very Easy")
        self.assertEqual(records[0]["extra_metadata"]["topic_id"], "TOP-01")
        self.assertEqual(records[0]["extra_metadata"]["approval_reference"], "APR-0001")

        with tempfile.TemporaryDirectory() as tmpdir:
            db = WorkflowDatabase(f"{tmpdir}/wf.db")
            kms = AdvancedKMSProvider()
            vault = SplitQuestionVault(kms, version="v1", db=db)
            summary = vault.ingest_and_encrypt(records, enforce_standard_3000=True, source_filename="full_31col.csv")
            self.assertEqual(summary.status_banner, "QUESTION BANK PROTECTED SUCCESSFULLY")
            self.assertEqual(summary.verification_status, "VERIFIED")

            # Verify Blind Selection Index preserves metadata WITHOUT plaintext question content
            blind = vault.get_blind_selection_index()
            first = next(b for b in blind if b.question_id == "FULL-0001")
            self.assertEqual(first.extra_metadata["subtopic"], "Sub-1")
            self.assertEqual(first.extra_metadata["difficulty_band"], "Very Easy")
            self.assertNotIn("question_text", first.extra_metadata)
            self.assertNotIn("correct_answer", first.extra_metadata)

            # Verify encrypted record decrypts with full options & metadata
            pt = vault.decrypt_question_authorized("FULL-0001")
            self.assertEqual(pt["correct_answer"], "Alpha 1")
            self.assertEqual(pt["extra_metadata"]["learning_outcome"], "LO-1")
            db.close()

    def test_12_missing_correct_option_and_invalid_hash_rejected(self) -> None:
        csv_text = (
            "question_id,topic_name,setter_id,difficulty_band,marks,question_text,option_A,option_B,option_C,option_D,correct_option,content_hash_sha256\n"
            "Q-12,Genetics,SETTER-01,Easy,1,Sample?,A,B,C,D,,not-a-valid-sha256\n"
        )
        _, rep = parse_and_validate_csv(csv_text, enforce_standard_3000=False)
        self.assertFalse(rep.valid)
        fields = {e["field"] for e in rep.errors}
        self.assertIn("correct_option", fields)
        self.assertIn("content_hash_sha256", fields)

    def test_13_three_band_easy_medium_hard_generates_paper_a_and_b(self) -> None:
        header = "question_id,topic_name,setter_id,difficulty_band,marks,question_text,option_A,option_B,option_C,option_D,correct_option\n"
        bands = ["Easy"] * 90 + ["Medium"] * 150 + ["Hard"] * 60
        rows = []
        idx = 0
        for t in range(1, 11):
            for q in range(300):
                idx += 1
                s = ((idx - 1) % 40) + 1
                rows.append(
                    f"TB-{idx:04d},Topic {t},SETTER-{s:02d},{bands[q]},1,"
                    f"Three-band Q{idx}?,A{idx},B{idx},C{idx},D{idx},A\n"
                )
        records, rep = parse_and_validate_csv(header + "".join(rows), enforce_standard_3000=True)
        self.assertTrue(rep.valid)

        kms = AdvancedKMSProvider()
        vault = SplitQuestionVault(kms, version="v1")
        vault.ingest_and_encrypt(records, enforce_standard_3000=True, source_filename="3band.csv")
        gen = BalancedPaperGenerator()
        seed = b"0123456789abcdef0123456789abcdef"
        pa, ra, _ = gen.generate_papers(vault.get_blind_selection_index(), seed, "CER-3B", 500, variant="A")
        pb, rb, _ = gen.generate_papers(vault.get_blind_selection_index(), seed, "CER-3B", 500, variant="B")
        self.assertEqual(ra.centre_count, 500)
        self.assertEqual(rb.centre_count, 500)
        self.assertEqual(len(pa[0].question_ids), 90)
        self.assertNotEqual(pa[0].question_ids, pb[0].question_ids)

    def test_14_metadata_preservation_and_option_text_answer_and_float_difficulty(self) -> None:
        csv_text = (
            "question_id,topic,setter_id,difficulty,marks,question_text,option_A,option_B,option_C,option_D,correct_answer,custom_board,exam_year\n"
            "Q-14,Genetics,SETTER-01,3.0,1,Which organelle has DNA?,Mitochondria,Golgi,Lysosome,Vacuole,Mitochondria,CBSE,2026\n"
        )
        records, rep = parse_and_validate_csv(csv_text, enforce_standard_3000=False)
        self.assertTrue(rep.valid, rep.errors)
        self.assertEqual(records[0]["difficulty"], 3)
        self.assertEqual(records[0]["correct_option"], "A")
        self.assertEqual(records[0]["extra_metadata"]["custom_board"], "CBSE")
        self.assertEqual(records[0]["extra_metadata"]["exam_year"], "2026")

    def test_15_duplicate_options_rejected(self) -> None:
        csv_text = (
            "question_id,topic,setter_id,difficulty,marks,question_text,option_A,option_B,option_C,option_D,correct_option\n"
            "Q-15,Genetics,SETTER-01,3,1,Sample question?,Same,Same,Other,Another,A\n"
        )
        _, rep = parse_and_validate_csv(csv_text, enforce_standard_3000=False)
        self.assertFalse(rep.valid)
        self.assertTrue(any(e["field"] == "option_B" for e in rep.errors))


if __name__ == "__main__":
    unittest.main()
