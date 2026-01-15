# Contributing to SecureCoding

Thank you for your interest in contributing! This document provides guidelines for contributing to this repository.

## 📋 How to Contribute

### Reporting Issues
- Use GitHub Issues to report bugs or suggest enhancements
- Provide clear, detailed descriptions
- Include code examples when relevant

### Submitting Code
1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Make your changes
4. Test your code thoroughly
5. Commit with clear messages (`git commit -m 'Add amazing feature'`)
6. Push to your branch (`git push origin feature/amazing-feature`)
7. Open a Pull Request

## 📝 Code Style Guidelines

### Python
- Follow PEP 8
- Use type hints
- Include docstrings for functions
- Maximum line length: 88 characters (Black formatter)

### JavaScript
- Use ES6+ syntax
- Follow ESLint recommended rules
- Use `const` and `let` (no `var`)
- Use meaningful variable names

## 📁 File Structure

When adding examples:
```
language/
├── examples/
│   └── your_secure_example.py    # Secure implementation
└── vulnerable/
    └── your_vulnerable_example.py # Vulnerable version (for learning)
```

## ✅ Checklist Before Submitting

- [ ] Code follows the style guidelines
- [ ] Examples include comments explaining security concepts
- [ ] Vulnerable examples have clear warnings
- [ ] Documentation is updated if needed
- [ ] No real secrets or credentials included

## 🙏 Thank You!

Every contribution helps make the developer community more security-aware!
