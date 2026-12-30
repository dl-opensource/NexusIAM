package com.nexusiam.ueba.support;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * 基线统计量计算。
 *
 * <p>刻意只做描述性统计（均值、标准差、分位数），不引入机器学习库：产品要求
 * 能向安全管理员解释为什么告警，而 3σ 这类判据可直接陈述 ——
 * 「过去 30 天平均每天登录 3 次、标准差 1.2 次，今天 41 次，偏离 31 个标准差」。
 * 黑盒模型无法给出这种解释。</p>
 */
public final class Statistics {

    private Statistics() {
    }

    /** 算术平均。空集合返回 0，调用方无需再判空。 */
    public static double mean(List<Double> values) {
        if (values == null || values.isEmpty()) {
            return 0d;
        }
        double sum = 0d;
        for (Double value : values) {
            sum += value == null ? 0d : value;
        }
        return sum / values.size();
    }

    /**
     * 总体标准差（除以 N 而非 N-1）。
     *
     * <p>用总体标准差而不是样本标准差，是因为基线覆盖的就是该用户在窗口内的全部观测，
     * 并不是从更大总体中抽样；样本标准差在 N 很小时会系统性放大离散度，导致漏报。</p>
     */
    public static double populationStddev(List<Double> values, double mean) {
        if (values == null || values.size() < 2) {
            return 0d;
        }
        double sum = 0d;
        for (Double value : values) {
            double delta = (value == null ? 0d : value) - mean;
            sum += delta * delta;
        }
        return Math.sqrt(sum / values.size());
    }

    /**
     * 线性插值分位数（与 Excel / NumPy 的默认算法一致）。
     *
     * @param sortedAsc 已升序排列的样本，方法内部不再排序，调用方负责
     * @param p         0-100
     */
    public static double percentile(List<Double> sortedAsc, double p) {
        if (sortedAsc == null || sortedAsc.isEmpty()) {
            return 0d;
        }
        if (sortedAsc.size() == 1) {
            return nz(sortedAsc.get(0));
        }
        double clamped = Math.max(0d, Math.min(100d, p));
        double rank = clamped / 100d * (sortedAsc.size() - 1);
        int lower = (int) Math.floor(rank);
        int upper = (int) Math.ceil(rank);
        if (lower == upper) {
            return nz(sortedAsc.get(lower));
        }
        double fraction = rank - lower;
        return nz(sortedAsc.get(lower)) + fraction * (nz(sortedAsc.get(upper)) - nz(sortedAsc.get(lower)));
    }

    /** 升序副本，供 {@link #percentile} 使用；不修改入参。 */
    public static List<Double> sortedCopy(List<Double> values) {
        List<Double> copy = new ArrayList<>(values == null ? List.of() : values);
        copy.removeIf(java.util.Objects::isNull);
        Collections.sort(copy);
        return copy;
    }

    /**
     * 观测值相对基线的偏离倍数（z-score），带离散度下限保护。
     *
     * <p>直接用 {@code (x-mean)/stddev} 在 stddev 为 0 时会除零，或者在基线极其稳定
     * （例如某用户 30 天每天都恰好登录 3 次）时，第 4 次登录就被判成「无穷大偏离」。
     * 这里把有效标准差抬到不低于 {@code max(1, mean * dispersionFloorRatio)}，
     * 含义是：波动小于「绝对 1 次或均值 25%」的差异不算异常。这既避免了误报，
     * 也保证了任何输入都能得到一个有限、可解释的数值。</p>
     *
     * @param observed            本次观测值
     * @param mean                基线均值
     * @param stddev              基线标准差
     * @param dispersionFloorRatio 相对离散度下限比例，取 {@code UebaProperties#dispersionFloorRatio}
     * @return 偏离倍数，负值表示低于基线
     */
    public static double deviation(double observed, double mean, double stddev, double dispersionFloorRatio) {
        double floor = Math.max(1d, Math.abs(mean) * Math.max(0d, dispersionFloorRatio));
        double effective = Math.max(stddev, floor);
        return (observed - mean) / effective;
    }

    /** 置信度归一到 [0,1]。基线置信度落库前要过这一道，避免 UI 出现 1.37 这种值。 */
    public static double clamp01(double value) {
        if (Double.isNaN(value)) {
            return 0d;
        }
        return Math.max(0d, Math.min(1d, value));
    }

    /** 保留两位小数，用于解释文本；避免把 3.0000000000000004 直接怼到用户脸上。 */
    public static double round2(double value) {
        if (Double.isNaN(value) || Double.isInfinite(value)) {
            return 0d;
        }
        return Math.round(value * 100d) / 100d;
    }

    /** 整数值直接输出，浮点值保留两位小数，用于拼接解释文本。 */
    public static String format(double value) {
        double rounded = round2(value);
        if (rounded == Math.rint(rounded) && Math.abs(rounded) < 1e15) {
            return String.valueOf((long) rounded);
        }
        return String.valueOf(rounded);
    }

    private static double nz(Double value) {
        return value == null ? 0d : value;
    }
}
