import 'package:material_ui/material_ui.dart';

import 'screens/shell_screen.dart';
import 'services/riskguard_controller.dart';
import 'theme/risk_theme.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(RiskGuardApp());
}

class RiskGuardApp extends StatelessWidget {
  final RiskGuardController controller;

  RiskGuardApp({super.key, RiskGuardController? controller})
      : controller = controller ?? RiskGuardController();

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'RiskGuard — Risk Technologies',
      debugShowCheckedModeBanner: false,
      theme: RiskTheme.dark(),
      home: ShellScreen(controller: controller),
    );
  }
}
