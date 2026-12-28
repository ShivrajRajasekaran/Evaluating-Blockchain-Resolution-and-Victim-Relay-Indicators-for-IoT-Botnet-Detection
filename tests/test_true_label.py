"""
tests/test_true_label — scoring against the TRUE generating class (revision R1).

Review item P0-1: Track B flips 2% of window labels and keeps the true class in
``original_label``. A recall against the recorded label therefore has a ceiling
below 1. These tests pin the machinery that reports that ceiling and scores the
same models, at the same validation-calibrated thresholds, against the true
class.
"""
from __future__ import annotations

import unittest
import warnings

import numpy as np

from src import config as C
from src.evaluate import experiment as E
from src.schema import columns as K
from tests.helpers import iot23_frame, mock_frame
from tests.test_experiment import separable_track_b


class LabelNoiseProfile(unittest.TestCase):
    def test_ceiling_is_one_minus_generated_benign_share_of_labelled_positives(self):
        #            labelled positives (4): two truly malicious, two noise
        y_noisy = np.array([1, 1, 1, 1, 0, 0, 0, 0, 0, 0])
        y_true = np.array([1, 1, 0, 0, 0, 0, 0, 0, 0, 1])
        p = E.label_noise_profile(y_noisy, y_true)
        self.assertEqual(p["n_labelled_positive"], 4)
        self.assertEqual(p["n_labelled_positive_generated_benign"], 2)
        self.assertEqual(p["n_labelled_negative_generated_malicious"], 1)
        self.assertEqual(p["ceiling_tp_windows"], 2)
        self.assertAlmostEqual(p["ceiling_recall"], 0.5)
        self.assertEqual(p["n_true_positive_class"], 3)

    def test_no_labelled_positive_gives_no_ceiling_not_zero(self):
        p = E.label_noise_profile(np.zeros(3, int), np.zeros(3, int))
        self.assertIsNone(p["ceiling_recall"])


class TrueBinary(unittest.TestCase):
    def test_mock_frame_maps_original_label_to_binary(self):
        df = mock_frame(3, research_class=K.CLS_COMBINED_MOCK)
        np.testing.assert_array_equal(E.true_binary(df), [1, 1, 1])

    def test_real_frame_has_no_true_class_and_is_not_defaulted(self):
        # IoT-23 stores the verbatim dataset label in original_label, which is
        # not a research class: no true-label scoring, rather than a guess.
        self.assertIsNone(E.true_binary(iot23_frame(3)))


class TrueLabelScoring(unittest.TestCase):
    def test_counts_cross_both_labelings(self):
        y_noisy = np.array([1, 1, 0, 0])
        y_true = np.array([1, 0, 1, 0])
        s = np.array([0.9, 0.9, 0.9, 0.1])
        m = E._true_label_scoring(y_noisy, y_true, s, 0.5)
        self.assertEqual(m["tp"], 2)              # rows 0 and 2 vs the true class
        self.assertEqual(m["fp"], 1)              # row 1
        self.assertEqual(m["flagged_noisy_pos_true_pos"], 1)
        self.assertEqual(m["flagged_noisy_pos_true_neg"], 1)
        self.assertEqual(m["flagged_noisy_neg_true_pos"], 1)
        self.assertEqual(m["flagged_noisy_neg_true_neg"], 0)
        self.assertAlmostEqual(m["recall"], 1.0)
        self.assertAlmostEqual(m["fpr"], 0.5)


class RunIncrementalTrueLabel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        warnings.simplefilter("ignore")
        df = separable_track_b()
        # Inject annotation error the way the generator does: change the
        # recorded class, keep original_label as the truth.
        ben = np.flatnonzero(df[K.RESEARCH_CLASS].to_numpy() == K.CLS_BENIGN_MOCK)
        flip = ben[::37]
        df.loc[flip, K.RESEARCH_CLASS] = K.CLS_COMBINED_MOCK
        df.loc[flip, K.LABEL_BINARY] = 1
        cls.n_flipped = len(flip)
        d = C.load_config().as_dict()
        d["evaluation"]["n_bootstrap"] = 100
        d["models"]["random_forest"]["n_estimators"] = 40
        cls.cfg = C.ConfigNode(d)
        cls.res = E.run_incremental(df, cfg=cls.cfg, seed=42,
                                    model_name="RandomForest")

    def test_label_noise_block_is_reported(self):
        ln = self.res["label_noise"]
        self.assertGreater(ln["n_labelled_positive_generated_benign"], 0)
        self.assertAlmostEqual(
            ln["ceiling_recall"],
            1 - ln["n_labelled_positive_generated_benign"]
            / ln["n_labelled_positive"], places=6)
        self.assertEqual(ln["headroom_windows_noisy_label"],
                         ln["ceiling_tp_windows"] - ln["base_tp_noisy_label"])

    def test_true_label_metrics_use_the_same_threshold(self):
        for name, op in self.res["operating_points"].items():
            t = op["test_true_label"]
            self.assertEqual(t["tp"] + t["fn"], t["n_positive"])
            # flagged windows are the same set under both labelings
            flagged_noisy = op["test"]["tp"] + op["test"]["fp"]
            self.assertEqual(t["tp"] + t["fp"], flagged_noisy)

    def test_true_label_bootstrap_for_every_augmented_set(self):
        for name, c in self.res["comparisons"].items():
            d = c["delta_true_label"]["recall"]
            self.assertLessEqual(d["ci_low"], d["ci_high"])
            self.assertEqual(d["n_resamples"], 100)
        self.assertIn("verdict_true_label", self.res)

    def test_recorded_label_comparison_is_still_reported(self):
        # The true-label endpoint is added NEXT TO the recorded-label one; it
        # does not replace it.
        for c in self.res["comparisons"].values():
            for metric in ("recall", "f1", "precision"):
                self.assertIn(metric, c["delta"])
        self.assertIn("verdict", self.res)


if __name__ == "__main__":
    unittest.main()
