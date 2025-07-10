package com.benny.task_management.service;

import com.benny.task_management.dto.AuthResponse;
import com.benny.task_management.dto.LoginRequest;
import com.benny.task_management.dto.RegisterRequest;

public interface AuthService {
    AuthResponse register(RegisterRequest request);
    AuthResponse login(LoginRequest request);
}
