import 'package:material_ui/material_ui.dart';

class RiskColors {
  static const Color bgDark = Color(0xFF0B1120);
  static const Color surfaceDark = Color(0xFF111C35);
  static const Color cardDark = Color(0xFF172542);
  static const Color borderDark = Color(0xFF26385E);

  static const Color primary = Color(0xFF0EA5E9); // Risk Technologies Electric Cyan
  static const Color primaryLight = Color(0xFF38BDF8);
  static const Color emerald = Color(0xFF10B981); // Shield Active
  static const Color amber = Color(0xFFF59E0B); // Cooldown / Warning
  static const Color crimson = Color(0xFFEF4444); // Blocked / Locked
  static const Color textPrimary = Color(0xFFF8FAFC);
  static const Color textSecondary = Color(0xFF94A3B8);
}

class RiskTheme {
  static ThemeData dark() {
    final base = ThemeData.dark(useMaterial3: true);
    return base.copyWith(
      scaffoldBackgroundColor: RiskColors.bgDark,
      colorScheme: const ColorScheme.dark(
        primary: RiskColors.primary,
        secondary: RiskColors.emerald,
        error: RiskColors.crimson,
        surface: RiskColors.surfaceDark,
        onSurface: RiskColors.textPrimary,
      ),
      cardTheme: CardThemeData(
        color: RiskColors.cardDark,
        elevation: 0,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(14),
          side: const BorderSide(color: RiskColors.borderDark, width: 1),
        ),
      ),
      appBarTheme: const AppBarTheme(
        backgroundColor: RiskColors.surfaceDark,
        foregroundColor: RiskColors.textPrimary,
        elevation: 0,
        centerTitle: false,
      ),
      navigationRailTheme: const NavigationRailThemeData(
        backgroundColor: RiskColors.surfaceDark,
        selectedIconTheme: IconThemeData(color: RiskColors.primaryLight),
        unselectedIconTheme: IconThemeData(color: RiskColors.textSecondary),
        selectedLabelTextStyle: TextStyle(
          color: RiskColors.primaryLight,
          fontWeight: FontWeight.w600,
        ),
        unselectedLabelTextStyle: TextStyle(color: RiskColors.textSecondary),
        indicatorColor: Color(0x260EA5E9),
      ),
      navigationBarTheme: NavigationBarThemeData(
        backgroundColor: RiskColors.surfaceDark,
        indicatorColor: const Color(0x260EA5E9),
        labelTextStyle: WidgetStateProperty.resolveWith((states) {
          if (states.contains(WidgetState.selected)) {
            return const TextStyle(
              color: RiskColors.primaryLight,
              fontSize: 12,
              fontWeight: FontWeight.w600,
            );
          }
          return const TextStyle(color: RiskColors.textSecondary, fontSize: 12);
        }),
      ),
      inputDecorationTheme: InputDecorationTheme(
        filled: true,
        fillColor: RiskColors.bgDark,
        border: OutlineInputBorder(
          borderRadius: BorderRadius.circular(10),
          borderSide: const BorderSide(color: RiskColors.borderDark),
        ),
        enabledBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(10),
          borderSide: const BorderSide(color: RiskColors.borderDark),
        ),
        focusedBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(10),
          borderSide: const BorderSide(color: RiskColors.primary, width: 1.5),
        ),
      ),
      elevatedButtonTheme: ElevatedButtonThemeData(
        style: ElevatedButton.styleFrom(
          backgroundColor: RiskColors.primary,
          foregroundColor: Colors.white,
          padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 14),
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(10),
          ),
        ),
      ),
    );
  }
}
